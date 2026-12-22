// Package main implements the DFIR-Bus Go client (mirrors volscope/bus/node.py).
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	Magic   uint16 = 0x4D54
	Version uint8  = 1
	HdrSize        = 24
	MaxPayload     = 8 * 1024 * 1024

	BroadcastID uint16 = 0xFFFF

	TypeRegister uint8 = 0x01
	TypeDiscover uint8 = 0x02
	TypeCall     uint8 = 0x03
	TypeReply    uint8 = 0x04
	TypeEvent    uint8 = 0x05
)

// Flags mirror protocol.Flags.
const (
	FlagStreamStart uint8 = 0x01
	FlagStreamData  uint8 = 0x02
	FlagStreamEnd   uint8 = 0x04
	FlagRawBinary   uint8 = 0x08
	FlagEncrypted   uint8 = 0x10
)

type Packet struct {
	Type    uint8
	Flags   uint8
	Src     uint16
	Dst     uint16
	CorrID  uint32
	Data    map[string]any
	Payload []byte // raw payload (set when Flags has RawBinary)
}

type MethodHandler func(params map[string]any) (any, error)
type EventHandler func(payload map[string]any)

type ToolNode struct {
	Name    string
	Operator string
	CaseID  string
	NodeID  uint16

	conn    net.Conn
	writeMu sync.Mutex

	methods map[string]MethodHandler
	subs    map[string]EventHandler

	pendingMu sync.Mutex
	pending   map[uint32]chan *Packet
	corrSeq   uint32

	OnDisconnect func()
}

func NewToolNode(name string) *ToolNode {
	return &ToolNode{
		Name:    name,
		CaseID:  "default_case",
		methods: make(map[string]MethodHandler),
		subs:    make(map[string]EventHandler),
		pending: make(map[uint32]chan *Packet),
	}
}

func (n *ToolNode) RegisterMethod(name string, fn MethodHandler) {
	n.methods[name] = fn
}

func (n *ToolNode) Subscribe(topic string, fn EventHandler) {
	n.subs[topic] = fn
}

func (n *ToolNode) Connect(addr string) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	n.conn = conn
	go n.recvLoop()

	methodNames := make([]string, 0, len(n.methods))
	for k := range n.methods {
		methodNames = append(methodNames, k)
	}
	subTopics := make([]string, 0, len(n.subs))
	for k := range n.subs {
		subTopics = append(subTopics, k)
	}
	if n.Operator == "" {
		n.Operator = "go-node"
	}

	res, err := n.sendAndWait(TypeRegister, 0, map[string]any{
		"name":     n.Name,
		"methods":  methodNames,
		"subs":     subTopics,
		"operator": n.Operator,
		"case_id":  n.CaseID,
	})
	if err != nil {
		return err
	}
	if id, ok := res.Data["id"].(float64); ok {
		n.NodeID = uint16(id)
	}
	return nil
}

// Call invokes a method on a named tool and waits for the reply.
func (n *ToolNode) Call(targetTool, method string, params map[string]any) (map[string]any, error) {
	pkt, err := n.sendAndWait(TypeCall, 0, map[string]any{
		"target": targetTool,
		"method": method,
		"params": params,
	})
	if err != nil {
		return nil, err
	}
	return pkt.Data, nil
}

func (n *ToolNode) Discover() ([]any, error) {
	pkt, err := n.sendAndWait(TypeDiscover, 0, map[string]any{})
	if err != nil {
		return nil, err
	}
	nodes, _ := pkt.Data["nodes"].([]any)
	return nodes, nil
}

func (n *ToolNode) Emit(topic string, payload map[string]any) error {
	return n.sendPacket(TypeEvent, n.NodeID, 0, 0, 0, map[string]any{
		"topic":   topic,
		"payload": payload,
	})
}

func (n *ToolNode) Ping() (map[string]any, error) {
	pkt, err := n.sendAndWait(0x40, 0, map[string]any{})
	if err != nil {
		return nil, err
	}
	return pkt.Data, nil
}

func (n *ToolNode) sendAndWait(ptype uint8, dst uint16, data map[string]any) (*Packet, error) {
	cid := atomic.AddUint32(&n.corrSeq, 1)
	ch := make(chan *Packet, 1)

	n.pendingMu.Lock()
	n.pending[cid] = ch
	n.pendingMu.Unlock()

	if err := n.sendPacket(ptype, n.NodeID, dst, cid, 0, data); err != nil {
		n.pendingMu.Lock()
		delete(n.pending, cid)
		n.pendingMu.Unlock()
		return nil, err
	}

	pkt, ok := <-ch
	if !ok {
		return nil, fmt.Errorf("connection closed waiting for reply")
	}
	return pkt, nil
}

func (n *ToolNode) sendPacket(ptype uint8, src, dst uint16, corrID uint32, flags uint8, data map[string]any) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(payload) > MaxPayload {
		return fmt.Errorf("payload too large: %d", len(payload))
	}
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.BigEndian, Magic)
	buf.WriteByte(Version)
	buf.WriteByte(ptype)
	buf.WriteByte(flags)
	buf.WriteByte(4) // priority
	binary.Write(buf, binary.BigEndian, src)
	binary.Write(buf, binary.BigEndian, dst)
	binary.Write(buf, binary.BigEndian, caseHash16(n.CaseID))
	binary.Write(buf, binary.BigEndian, corrID)
	binary.Write(buf, binary.BigEndian, uint32(0)) // seq (unused without encryption)
	binary.Write(buf, binary.BigEndian, uint32(len(payload)))
	buf.Write(payload)

	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	_, err = n.conn.Write(buf.Bytes())
	return err
}

func caseHash16(caseID string) uint16 {
	// stable 16-bit case discriminator, mirrors protocol.case_hash16
	sum := sha256.Sum256([]byte(caseID))
	return binary.BigEndian.Uint16(sum[:2])
}

func (n *ToolNode) recvLoop() {
	hdr := make([]byte, HdrSize)
	for {
		if _, err := io.ReadFull(n.conn, hdr); err != nil {
			n.failAllPending()
			if n.OnDisconnect != nil {
				n.OnDisconnect()
			}
			return
		}
		magic := binary.BigEndian.Uint16(hdr[0:2])
		ver := hdr[2]
		ptype := hdr[3]
		flags := hdr[4]
		src := binary.BigEndian.Uint16(hdr[6:8])
		// header layout: magic(0-1) ver(2) type(3) flags(4) prio(5) src(6-7)
		// dst(8-9) case(10-11) corr(12-15) seq(16-19) length(20-23)
		corrID := binary.BigEndian.Uint32(hdr[12:16])
		length := binary.BigEndian.Uint32(hdr[20:24])

		if magic != Magic || ver != Version {
			n.conn.Close()
			n.failAllPending()
			return
		}
		if length > MaxPayload {
			n.conn.Close()
			n.failAllPending()
			return
		}

		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(n.conn, payload); err != nil {
				n.failAllPending()
				return
			}
		}

		var data map[string]any
		if flags&FlagRawBinary == 0 {
			_ = json.Unmarshal(payload, &data)
		}

		switch ptype {
		case TypeReply:
			n.pendingMu.Lock()
			ch, ok := n.pending[corrID]
			if ok {
				delete(n.pending, corrID)
			}
			n.pendingMu.Unlock()
			if ok {
				ch <- &Packet{Type: ptype, Flags: flags, Src: src, CorrID: corrID, Data: data, Payload: payload}
			}

		case TypeCall:
			go n.handleIncomingCall(src, corrID, data)

		case TypeEvent:
			topic, _ := data["topic"].(string)
			if cb, ok := n.subs[topic]; ok {
				pl, _ := data["payload"].(map[string]any)
				go cb(pl)
			}

		default:
			// PONG / SYNC_DATA / errors: resolve like a reply when pending
			n.pendingMu.Lock()
			ch, ok := n.pending[corrID]
			if ok {
				delete(n.pending, corrID)
			}
			n.pendingMu.Unlock()
			if ok {
				ch <- &Packet{Type: ptype, Flags: flags, Src: src, CorrID: corrID, Data: data, Payload: payload}
			}
		}
	}
}

func (n *ToolNode) failAllPending() {
	n.pendingMu.Lock()
	for cid, ch := range n.pending {
		close(ch)
		delete(n.pending, cid)
	}
	n.pendingMu.Unlock()
}

func (n *ToolNode) handleIncomingCall(src uint16, corrID uint32, data map[string]any) {
	method, _ := data["method"].(string)
	params, _ := data["params"].(map[string]any)

	fn, ok := n.methods[method]
	if !ok {
		_ = n.sendPacket(TypeReply, n.NodeID, src, corrID, 0, map[string]any{"error": "unknown method"})
		return
	}
	out, err := fn(params)
	if err != nil {
		_ = n.sendPacket(TypeReply, n.NodeID, src, corrID, 0, map[string]any{"error": err.Error()})
		return
	}
	_ = n.sendPacket(TypeReply, n.NodeID, src, corrID, 0, map[string]any{"result": out})
}

func (n *ToolNode) Close() error {
	return n.conn.Close()
}
