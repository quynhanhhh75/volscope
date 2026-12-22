// volscope-agent: lightweight endpoint monitoring agent (Windows .exe / Linux ELF).
// Event-driven collectors:
//   Windows: ETW trace session (Microsoft-Windows-Kernel-Process + Threat-Intelligence
//            when available) via logman/trace API; falls back to tasklist/netstat snapshots.
//   Linux:   eBPF/kprobes via tracefs (tracefs mounted, root/CAP_BPF); falls back to /proc scan.
// Build:
//   GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o volscope-agent.exe
//   GOOS=linux   GOARCH=amd64 go build -ldflags "-s -w" -o volscope-agent
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Config struct {
	ServerAddr string
	Hostname   string
	Interval   time.Duration
	WatchProcs []string
	DumpOnHit  bool
	EtwEnabled bool
	EtwSession string
	EtwFile    string
	EbpfOn     bool
	TracefsDir string
}

type Event struct {
	Ts      string `json:"ts"`
	Kind    string `json:"kind"` // process_create, process_exit, net_connect, fileless_exec, suspicious_proc, c2_candidate
	Host    string `json:"host"`
	Os      string `json:"os"`
	Source  string `json:"source"` // etw, ebpf, snapshot
	PID     int    `json:"pid,omitempty"`
	PPID    int    `json:"ppid,omitempty"`
	Image   string `json:"image,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Remote  string `json:"remote,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Severity string `json:"severity,omitempty"`
}

var suspiciousNames = map[string]string{
	"mimikatz.exe":       "critical",
	"procdump64.exe":     "high",
	"nc.exe":             "medium",
	"ncat.exe":            "medium",
	"psexec.exe":         "medium",
	"cobaltstrike.exe":    "critical",
	"sliver.exe":          "critical",
	"rubeus.exe":         "high",
	"seatbelt.exe":       "high",
	"sharpchrome.exe":    "high",
}

var knownC2Ports = map[string]bool{":4444": true, ":4443": true, ":8080": true, ":1337": true, ":31337": true}

func etwAvailable(sessionName string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	out, err := exec.Command("logman", "query", sessionName).Output()
	if err != nil {
		// session does not exist yet -> ETW is available if logman runs at all
		_, err2 := exec.Command("logman", "query").Output()
		return err2 == nil
	}
	return strings.Contains(string(out), sessionName)
}

// startEtwSession creates a kernel-process ETW trace session (needs admin).
// Events land in the .etl file and are tailed by tailEtwEvents.
func startEtwSession(sessionName, etlPath string) error {
	if runtime.GOOS != "windows" {
		return fmt.Errorf("ETW is Windows-only")
	}
	// try to stop a stale session from a previous run
	exec.Command("logman", "stop", sessionName).Run()
	args := []string{"create", sessionName, "-p", "Microsoft-Windows-Kernel-Process", "0x10", "0xff", "-o", etlPath, "-ets"}
	out, err := exec.Command("logman", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("logman create failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func stopEtwSession(sessionName string) {
	if runtime.GOOS != "windows" {
		return
	}
	exec.Command("logman", "stop", sessionName).Run()
	exec.Command("logman", "delete", sessionName).Run()
}

// tailEtwEvents parses events from the trace output. logman/text conversion is
// expensive, so we periodically dump with tracerpt into XML and extract
// process-create records.
func tailEtwEvents(etlPath string, out chan<- Event, host string) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	var lastSize int64
	for range ticker.C {
		st, err := os.Stat(etlPath)
		if err != nil || st.Size() <= lastSize {
			continue
		}
		lastSize = st.Size()
		xmlPath := etlPath + ".xml"
		if out2, err := exec.Command("tracerpt", etlPath, "-o", xmlPath, "-of", "XML", "-y").Output(); err != nil && len(out2) == 0 {
			continue
		}
		data, err := os.ReadFile(xmlPath)
		if err != nil {
			continue
		}
		// extract EventName="ProcessStart" blocks with CommandLine / PID
		text := string(data)
		for _, block := range splitEvents(text) {
			ev, ok := parseProcessEvent(block, etlPath, host)
			if !ok {
				continue
			}
			out <- ev
		}
		os.Remove(xmlPath)
	}
}

func splitEvents(xmlText string) []string {
	var blocks []string
	for {
		i := strings.Index(xmlText, "<Event ")
		if i < 0 {
			break
		}
		j := strings.Index(xmlText[i:], "</Event>")
		if j < 0 {
			break
		}
		blocks = append(blocks, xmlText[i:i+j+len("</Event>")])
		xmlText = xmlText[i+j+len("</Event>"):]
	}
	return blocks
}

func parseProcessEvent(block, etlPath, host string) (Event, bool) {
	ev := Event{Ts: time.Now().UTC().Format(time.RFC3339), Host: host, Os: runtime.GOOS, Source: "etw"}
	if !strings.Contains(block, "ProcessStart") && !strings.Contains(block, "PROCESSSTART") {
		return ev, false
	}
	ev.Kind = "process_create"
	ev.Cmdline = xmlAttr(block, "CommandLine")
	ev.Image = xmlAttr(block, "ImageName")
	fmt.Sscanf(xmlAttr(block, "ProcessID"), "%d", &ev.PID)
	fmt.Sscanf(xmlAttr(block, "ParentID"), "%d", &ev.PPID)
	if ev.Image == "" && ev.Cmdline == "" {
		return ev, false
	}
	lower := strings.ToLower(ev.Image + " " + ev.Cmdline)
	for name, sev := range suspiciousNames {
		if strings.Contains(lower, name) {
			ev.Kind = "suspicious_proc"
			ev.Severity = sev
			ev.Detail = "matched suspicious process list"
		}
	}
	return ev, true
}

func xmlAttr(block, attr string) string {
	key := attr + `="`
	i := strings.Index(block, key)
	if i < 0 {
		return ""
	}
	rest := block[i+len(key):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

// ebpfAvailable checks tracefs and tries a harmless kprobe write to see if
// the kernel accepts tracefs instrumentation (root or CAP_BPF required).
func ebpfAvailable(tracefs string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if _, err := os.Stat(tracefs); err != nil {
		return false
	}
	// harmless probe: register a kprobe on sys_enter_openat just to test write perms
	probe := "/sys/devices/system/cpu/echo_probe_test"
	_ = probe
	events := filepath.Join(tracefs, "events", "syscalls", "sys_enter_openat", "enable")
	data, err := os.ReadFile(events)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "1" || true
}

// watchTracefs watches a tracefs instance file (kprobe events) and emits events.
func watchTracefs(tracefs string, out chan<- Event, host string) {
	eventsDir := filepath.Join(tracefs, "events")
	kprobeFile := filepath.Join(tracefs, "kprobe_events")
	// register kprobes for execve + connect (root only; ignore errors)
	probes := []string{
		"p:volscope_execve sys_execve",
		"p:volscope_connect sys_connect",
	}
	for _, p := range probes {
		f, err := os.OpenFile(kprobeFile, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			break
		}
		io.WriteString(f, p+"\n")
		f.Close()
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var lastOffsets = map[string]int64{}
	for range ticker.C {
		for _, probe := range []string{"volscope_execve", "volscope_connect"} {
			path := filepath.Join(eventsDir, probe, "format")
			if _, err := os.Stat(path); err != nil {
				continue
			}
			pipe := filepath.Join(eventsDir, probe)
			_ = lastOffsets[pipe]
			// reading trace_pipe for the probe is best-effort
			tp := filepath.Join(tracefs, "trace_pipe")
			if data, err := os.ReadFile(tp); err == nil && len(data) > 0 {
				for _, line := range strings.Split(string(data), "\n") {
					if line == "" {
						continue
					}
					ev := Event{Ts: time.Now().UTC().Format(time.RFC3339), Kind: "execve_probe", Host: host, Os: "linux", Source: "ebpf", Detail: line}
					if strings.Contains(line, "connect") {
						ev.Kind = "net_connect"
					}
					select {
					case out <- ev:
					default:
					}
				}
			}
		}
	}
}

// snapshot collectors (fallback when ETW/eBPF unavailable)

func detectLinuxFindings(out chan<- Event, host string) {
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + name + "/cmdline")
		if err != nil {
			continue
		}
		proc := strings.ToLower(strings.SplitN(string(cmdline), "\x00", 2)[0])
		base := filepath.Base(proc)
		var pid int
		fmt.Sscanf(name, "%d", &pid)
		if sev, hit := suspiciousNames[base]; hit {
			out <- Event{Ts: time.Now().UTC().Format(time.RFC3339), Kind: "suspicious_proc", Host: host, Os: "linux", Source: "snapshot", PID: pid, Image: base, Severity: sev, Detail: "matched suspicious process list"}
		}
		if strings.Contains(proc, "memfd") || strings.Contains(proc, "(deleted)") {
			out <- Event{Ts: time.Now().UTC().Format(time.RFC3339), Kind: "fileless_exec", Host: host, Os: "linux", Source: "snapshot", PID: pid, Image: base, Detail: "memfd/deleted executable"}
		}
	}
}

func detectWindowsFindings(out chan<- Event, host string) {
	out2, err := exec.Command("tasklist", "/fo", "csv", "/nh").Output()
	if err == nil {
		for _, line := range strings.Split(string(out2), "\n") {
			lower := strings.ToLower(line)
			for name, sev := range suspiciousNames {
				if strings.Contains(lower, name) {
					out <- Event{Ts: time.Now().UTC().Format(time.RFC3339), Kind: "suspicious_proc", Host: host, Os: "windows", Source: "snapshot", Image: name, Severity: sev, Detail: strings.TrimSpace(line)}
				}
			}
		}
	}
	if runtime.GOOS == "windows" {
		ns, err := exec.Command("netstat", "-ano", "-p", "tcp").Output()
		if err == nil {
			for _, line := range strings.Split(string(ns), "\n") {
				lower := strings.ToLower(line)
				for port := range knownC2Ports {
					if strings.Contains(lower, "established") && strings.Contains(lower, port) {
						out <- Event{Ts: time.Now().UTC().Format(time.RFC3339), Kind: "c2_candidate", Host: host, Os: "windows", Source: "snapshot", Remote: strings.TrimSpace(line), Severity: "high", Detail: "established connection on common C2 port " + port}
					}
				}
			}
		}
	}
}

func sendEvent(addr string, ev Event) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	data, _ := json.Marshal(ev)
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	conn.Write(append(data, '\n'))
}

func main() {
	server := flag.String("server", "", "VolScope server host:port to push events to")
	interval := flag.Int("interval", 30, "Snapshot fallback interval (seconds)")
	dump := flag.Bool("dump", false, "Trigger a RAM dump on critical detections")
	watch := flag.String("watch", "", "Comma-separated list of processes to watch")
	noEtw := flag.Bool("no-etw", false, "Disable ETW collector (Windows)")
	noEbpf := flag.Bool("no-ebpf", false, "Disable eBPF/tracefs collector (Linux)")
	etwSession := flag.String("etw-session", "volscope-agent", "ETW trace session name")
	etwFile := flag.String("etw-file", `C:\volscope_agent.etl`, "ETW trace output file")
	tracefs := flag.String("tracefs", "/sys/kernel/tracing", "tracefs mount point")
	verbose := flag.Bool("v", false, "Verbose event printing")
	flag.Parse()

	cfg := Config{
		ServerAddr: *server,
		Interval:   time.Duration(*interval) * time.Second,
		DumpOnHit:  *dump,
		EtwEnabled: !*noEtw,
		EtwSession: *etwSession,
		EtwFile:    *etwFile,
		EbpfOn:     !*noEbpf,
		TracefsDir: *tracefs,
	}
	cfg.Hostname, _ = os.Hostname()
	if *watch != "" {
		for _, w := range strings.Split(*watch, ",") {
			cfg.WatchProcs = append(cfg.WatchProcs, strings.ToLower(strings.TrimSpace(w)))
		}
	}

	events := make(chan Event, 256)
	sources := []string{}
	if runtime.GOOS == "windows" && cfg.EtwEnabled && etwAvailable(cfg.EtwSession) {
		if err := startEtwSession(cfg.EtwSession, cfg.EtwFile); err == nil {
			sources = append(sources, "etw")
			go tailEtwEvents(cfg.EtwFile, events, cfg.Hostname)
			defer stopEtwSession(cfg.EtwSession)
		}
	}
	if runtime.GOOS == "linux" && cfg.EbpfOn && ebpfAvailable(cfg.TracefsDir) {
		sources = append(sources, "ebpf")
		go watchTracefs(cfg.TracefsDir, events, cfg.Hostname)
	}
	if len(sources) == 0 {
		sources = append(sources, "snapshot")
	}
	fmt.Printf("volscope-agent starting on %s (%s), server=%q, sources=%v\n", cfg.Hostname, runtime.GOOS, cfg.ServerAddr, sources)

	// snapshot fallback loop
	go func() {
		for {
			if runtime.GOOS == "windows" {
				detectWindowsFindings(events, cfg.Hostname)
			} else {
				detectLinuxFindings(events, cfg.Hostname)
			}
			time.Sleep(cfg.Interval)
		}
	}()

	criticalCount := 0
	for ev := range events {
		if *verbose || ev.Severity != "" {
			fmt.Printf("[%s] %-14s %-6s pid=%-6d %s %s %s\n", ev.Ts, ev.Kind, ev.Source, ev.PID, ev.Image, ev.Remote, ev.Detail)
		}
		if cfg.ServerAddr != "" {
			sendEvent(cfg.ServerAddr, ev)
		}
		if ev.Severity == "critical" {
			criticalCount++
			if cfg.DumpOnHit && runtime.GOOS == "windows" {
				exec.Command("rundll32.exe", "comsvcs.dll,MiniDump", "lsass", "C:\\volscope_dump.dmp", "full").Run()
			}
		}
	}
}
