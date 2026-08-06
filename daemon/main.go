package main

import (
	"flag"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/creack/pty"
)

type Request struct {
	RequestID []byte   `json:"request_id"`
	Command   string   `json:"command"`
	Args      []string `json:"args"`
	Cwd       string   `json:"cwd"`
	HasStdin  bool     `json:"has_stdin"`
	Rows      uint16   `json:"rows"`
	Cols      uint16   `json:"cols"`
	Env       []string `json:"env"`
}

// CommandPolicy defines the list of permitted command basenames
var CommandPolicy = map[string]bool{
	"git":       true,
	"npm":       true,
	"kubectl":   true,
	"ls":        true,
	"cat":       true,
	"echo":      true,
	"grep":      true,
	"python3":   true,
	"python":    true,
	"sh":        true,
	"bash":      true,
	"sha256sum": true,
	"whoami":    true,
	"env":       true,
}

type FrameWriter struct {
	mu   sync.Mutex
	conn net.Conn
}

func (fw *FrameWriter) WriteFrame(streamType byte, requestID []byte, payload []byte) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()

	header := make([]byte, 21)
	header[0] = streamType
	copy(header[1:17], requestID)
	binary.BigEndian.PutUint32(header[17:21], uint32(len(payload)))

	if _, err := fw.conn.Write(header); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := fw.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

var (
	disableSanitization bool
	useBwrap            bool
)

func sanitizeAndMergeEnv(clientEnv []string) []string {
	if disableSanitization {
		// When sanitization is completely disabled, we merge the host's background env
		// with the client environment, allowing client env variables to overwrite host ones.
		merged := make(map[string]string)
		for _, envStr := range os.Environ() {
			parts := strings.SplitN(envStr, "=", 2)
			if len(parts) == 2 {
				merged[parts[0]] = parts[1]
			}
		}
		for _, envStr := range clientEnv {
			parts := strings.SplitN(envStr, "=", 2)
			if len(parts) == 2 {
				merged[parts[0]] = parts[1]
			}
		}
		var finalEnv []string
		for k, v := range merged {
			finalEnv = append(finalEnv, k+"="+v)
		}
		return finalEnv
	}

	// Baseline clean environment
	baseline := map[string]string{
		"PATH":      "/usr/local/bin:/usr/bin:/bin",
		"HOME":      "/tmp",
		"TERM":      "xterm-256color",
		"COLORTERM": "truecolor",
	}

	// Unsafe/dangerous environment variables to skip/deny
	denyList := map[string]bool{
		"PATH":                  true,
		"LD_PRELOAD":            true,
		"LD_LIBRARY_PATH":       true,
		"DYLD_INSERT_LIBRARIES": true,
		"DYLD_LIBRARY_PATH":     true,
		"LD_AUDIT":              true,
		"PYTHONPATH":            true,
		"NODE_PATH":             true,
		"PERL5LIB":              true,
		"RUBYLIB":               true,
	}

	isUnsafeKey := func(key string) bool {
		upperKey := strings.ToUpper(key)
		if denyList[upperKey] {
			return true
		}
		if strings.HasPrefix(upperKey, "SUDO_") {
			return true
		}
		// Deny host credentials/secrets
		unsafePatterns := []string{"SECRET", "PASSWORD", "TOKEN", "KEY", "AUTH", "PASS"}
		for _, pat := range unsafePatterns {
			if strings.Contains(upperKey, pat) {
				return true
			}
		}
		return false
	}

	merged := make(map[string]string)
	for k, v := range baseline {
		merged[k] = v
	}

	for _, envStr := range clientEnv {
		parts := strings.SplitN(envStr, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key, val := parts[0], parts[1]
		if !isUnsafeKey(key) {
			merged[key] = val
		}
	}

	var finalEnv []string
	for k, v := range merged {
		finalEnv = append(finalEnv, k+"="+v)
	}
	return finalEnv
}

func handleClient(conn net.Conn) {
	defer conn.Close()

	// Read 4-byte big-endian payload length
	var payloadLen uint32
	if err := binary.Read(conn, binary.BigEndian, &payloadLen); err != nil {
		return
	}

	// Guard against malformed or massive headers
	if payloadLen > 10*1024*1024 { // 10MB guard limit
		return
	}

	// Read exact body length
	jsonBytes := make([]byte, payloadLen)
	if _, err := io.ReadFull(conn, jsonBytes); err != nil {
		return
	}

	var req Request
	if err := json.Unmarshal(jsonBytes, &req); err != nil {
		return
	}

	fw := &FrameWriter{conn: conn}

	// 1. Policy check using base name of command
	cmdBase := filepath.Base(req.Command)
	if !CommandPolicy[cmdBase] {
		errBytes := []byte(fmt.Sprintf("[POLICY ERROR]: execution of command '%s' is prohibited\n", req.Command))
		_ = fw.WriteFrame(0x02, req.RequestID, errBytes)

		exitBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(exitBytes, 127)
		_ = fw.WriteFrame(0x03, req.RequestID, exitBytes)
		return
	}

	// 2. Resolve executable path on host
	execPath, err := exec.LookPath(req.Command)
	if err != nil {
		errBytes := []byte(fmt.Sprintf("[DAEMON ERROR]: executable not found: %v\n", err))
		_ = fw.WriteFrame(0x02, req.RequestID, errBytes)

		exitBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(exitBytes, 127)
		_ = fw.WriteFrame(0x03, req.RequestID, exitBytes)
		return
	}

	// 3. Construct and launch command
	var cmd *exec.Cmd
	var ptmx *os.File
	var spawnErr error

	if useBwrap {
		var bwrapCmd *exec.Cmd
		if bwrapCmd, spawnErr = buildBwrapCommand(execPath, req); spawnErr == nil {
			bwrapCmd.Dir = req.Cwd
			bwrapCmd.Env = sanitizeAndMergeEnv(req.Env)
			ptmx, spawnErr = pty.Start(bwrapCmd)
			if spawnErr == nil {
				cmd = bwrapCmd
			} else {
				fmt.Fprintf(os.Stderr, "bwrap launch failed, falling back to direct host execution. Error: %v\n", spawnErr)
			}
		} else {
			fmt.Fprintf(os.Stderr, "bwrap build failed, falling back to direct host execution. Error: %v\n", spawnErr)
		}
	}

	if cmd == nil {
		directCmd := exec.Command(execPath, req.Args...)
		directCmd.Dir = req.Cwd
		directCmd.Env = sanitizeAndMergeEnv(req.Env)
		ptmx, spawnErr = pty.Start(directCmd)
		if spawnErr != nil {
			errBytes := []byte(fmt.Sprintf("[DAEMON ERROR]: failed to spawn process: %v\n", spawnErr))
			_ = fw.WriteFrame(0x02, req.RequestID, errBytes)

			exitBytes := make([]byte, 4)
			binary.BigEndian.PutUint32(exitBytes, 1)
			_ = fw.WriteFrame(0x03, req.RequestID, exitBytes)
			return
		}
		cmd = directCmd
	}
	defer ptmx.Close()

	// Adjust PTY windows size if dimensions provided
	if req.Rows > 0 && req.Cols > 0 {
		_ = pty.Setsize(ptmx, &pty.Winsize{Rows: req.Rows, Cols: req.Cols})
	}

	// Handle standard input streaming if requested
	if req.HasStdin {
		go func() {
			_, _ = io.Copy(ptmx, conn)
		}()
	}

	// Read output from PTY master stream and frame back to socket
	buf := make([]byte, 32*1024)
	for {
		n, err := ptmx.Read(buf)
		if n > 0 {
			if errWrite := fw.WriteFrame(0x01, req.RequestID, buf[:n]); errWrite != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}

	// Await completion to grab true exit status
	exitCode := 0
	if errWait := cmd.Wait(); errWait != nil {
		if exitError, ok := errWait.(*exec.ExitError); ok {
			if status, ok := exitError.Sys().(syscall.WaitStatus); ok {
				exitCode = status.ExitStatus()
			} else {
				exitCode = 1
			}
		} else {
			exitCode = 1
		}
	}

	// Emit final 0x03 Exit frame
	exitBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(exitBytes, uint32(exitCode))
	_ = fw.WriteFrame(0x03, req.RequestID, exitBytes)
}

func buildBwrapCommand(execPath string, req Request) (*exec.Cmd, error) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		localBwrap := "/home/openclaw/.local/bin/bwrap"
		if _, errLocal := os.Stat(localBwrap); errLocal == nil {
			bwrapPath = localBwrap
		} else {
			return nil, fmt.Errorf("bwrap binary not found")
		}
	}

	args := []string{
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup",
	}

	// Read-only system binds to expose host OS utilities and libraries
	sysDirs := []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/var/lib"}
	for _, dir := range sysDirs {
		if _, err := os.Stat(dir); err == nil {
			args = append(args, "--ro-bind", dir, dir)
		}
	}

	// Mount proc and dev (required for PTY allocations)
	args = append(args, "--proc", "/proc", "--dev", "/dev")

	// Bind CWD read-write so developer tools can modify code / outputs
	if req.Cwd != "" {
		if _, err := os.Stat(req.Cwd); err == nil {
			args = append(args, "--bind", req.Cwd, req.Cwd)
		}
	}

	// Bind HOME read-write so tool configurations and caches work seamlessly
	homeDir := os.Getenv("HOME")
	if homeDir != "" {
		if _, err := os.Stat(homeDir); err == nil {
			args = append(args, "--bind", homeDir, homeDir)
		}
	}

	args = append(args, "--", execPath)
	args = append(args, req.Args...)

	cmd := exec.Command(bwrapPath, args...)
	return cmd, nil
}

func preflightCheckBwrap() bool {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		localBwrap := "/home/openclaw/.local/bin/bwrap"
		if _, errLocal := os.Stat(localBwrap); errLocal == nil {
			bwrapPath = localBwrap
		} else {
			return false
		}
	}

	args := []string{}
	sysDirs := []string{"/bin", "/lib", "/lib64", "/usr"}
	for _, dir := range sysDirs {
		if _, err := os.Stat(dir); err == nil {
			args = append(args, "--ro-bind", dir, dir)
		}
	}
	args = append(args, "--", "/bin/sh", "-c", "true")

	cmd := exec.Command(bwrapPath, args...)
	if err := cmd.Run(); err != nil {
		return false
	}
	return true
}

func main() {
	flag.BoolVar(&disableSanitization, "disable-sanitization", false, "Disable client environment sanitization (pass all client environment variables directly)")
	flag.BoolVar(&useBwrap, "bwrap", false, "Use bubblewrap (bwrap) to sandbox command execution")
	flag.Parse()

	if useBwrap {
		if !preflightCheckBwrap() {
			fmt.Fprintf(os.Stderr, "[WARNING]: Bubblewrap (bwrap) is restricted or not functional on this host (e.g. due to AppArmor or user namespace limits).\n")
			fmt.Fprintf(os.Stderr, "Falling back to high-fidelity direct host execution.\n")
			useBwrap = false
		} else {
			fmt.Println("[INFO]: Bubblewrap (bwrap) sandbox successfully verified and active.")
		}
	}

	socketPath := "/tmp/cmd_proxy.sock"
	_ = os.Remove(socketPath)

	l, err := net.Listen("unix", socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Daemon listener error: %v\n", err)
		os.Exit(1)
	}
	defer l.Close()

	if err := os.Chmod(socketPath, 0o666); err != nil {
		fmt.Fprintf(os.Stderr, "Daemon chmod error: %v\n", err)
		os.Exit(1)
	}

	for {
		conn, err := l.Accept()
		if err != nil {
			continue
		}
		go handleClient(conn)
	}
}
