// go-scanner: example DFIR-Bus node in Go.
// Registers a fast_hash method, subscribes to target.found, and calls the
// Python-side 'worker' tool to prove cross-language RPC over the bus.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"time"
)

func main() {
	node := NewToolNode("go_scanner")
	node.Operator = "go-analyst"
	node.CaseID = "INC-2026-089"

	node.RegisterMethod("fast_hash", func(params map[string]any) (any, error) {
		text, _ := params["text"].(string)
		sum := sha256.Sum256([]byte(text))
		return map[string]any{"sha256": hex.EncodeToString(sum[:])}, nil
	})

	node.RegisterMethod("sleep_probe", func(params map[string]any) (any, error) {
		ms, _ := params["ms"].(float64)
		if ms > 5000 {
			return nil, fmt.Errorf("refusing to sleep %v ms", ms)
		}
		time.Sleep(time.Duration(ms) * time.Millisecond)
		return map[string]any{"slept_ms": ms}, nil
	})

	node.Subscribe("target.found", func(payload map[string]any) {
		fmt.Printf("[EVENT] target.found: %v\n", payload)
	})

	addr := "127.0.0.1:9000"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	if err := node.Connect(addr); err != nil {
		fmt.Fprintf(os.Stderr, "connect failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Connected with NodeID=%d\n", node.NodeID)

	if len(os.Args) > 2 && os.Args[2] == "demo" {
		res, err := node.Call("worker", "double", map[string]any{"x": 21})
		if err != nil {
			fmt.Fprintf(os.Stderr, "call failed: %v\n", err)
			os.Exit(1)
		}
		result, _ := res["result"].(map[string]any)
		fmt.Printf("Result from Python worker: %v\n", result["value"])
		node.Close()
		return
	}

	// server mode: serve calls until killed
	select {}
}
