package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type TestRequest struct {
	RequestID []byte   `json:"request_id"`
	Command   string   `json:"command"`
	Args      []string `json:"args"`
	Cwd       string   `json:"cwd"`
	HasStdin  bool     `json:"has_stdin"`
	Rows      uint16   `json:"rows"`
	Cols      uint16   `json:"cols"`
	Env       []string `json:"env"`
}

func executeRequest(socketPath string, req TestRequest) (stdout []byte, stderr []byte, exitCode int, err error) {
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return nil, nil, 0, err
	}
	defer conn.Close()

	jsonBytes, err := json.Marshal(req)
	if err != nil {
		return nil, nil, 0, err
	}

	// Write JSON length prefix
	if err := binary.Write(conn, binary.BigEndian, uint32(len(jsonBytes))); err != nil {
		return nil, nil, 0, err
	}

	// Write JSON body
	if _, err := conn.Write(jsonBytes); err != nil {
		return nil, nil, 0, err
	}

	// Read loop
	headerBuf := make([]byte, 21)
	for {
		_, err := io.ReadFull(conn, headerBuf)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, nil, 0, err
		}

		streamType := headerBuf[0]
		payloadLen := binary.BigEndian.Uint32(headerBuf[17:21])

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
				return nil, nil, 0, err
			}
		}

		switch streamType {
		case 0x01: // STDOUT
			stdout = append(stdout, payload...)
		case 0x02: // STDERR
			stderr = append(stderr, payload...)
		case 0x03: // EXIT
			if len(payload) >= 4 {
				exitCode = int(binary.BigEndian.Uint32(payload[:4]))
				return stdout, stderr, exitCode, nil
			}
		}
	}

	return stdout, stderr, 0, nil
}

func TestPolicyValidation(t *testing.T) {
	// Spin up host-proxy daemon (via running its main or a test instance)
	// For testing, let's make sure the host-proxy daemon is running. We will spawn the compiled host-proxy.
	cmd := exec.Command("./host-proxy")
	err := cmd.Start()
	if err != nil {
		t.Fatalf("Failed to start daemon: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	// Wait for socket to be ready
	time.Sleep(100 * time.Millisecond)

	t.Run("Blocked Command Policy Check", func(t *testing.T) {
		req := TestRequest{
			RequestID: []byte("0123456789abcdef"),
			Command:   "nc", // Blocked binary
			Args:      []string{"-l", "8080"},
			Cwd:       "/",
		}
		stdout, stderr, exitCode, err := executeRequest("/tmp/cmd_proxy.sock", req)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		if exitCode != 127 {
			t.Errorf("Expected exit code 127, got %d", exitCode)
		}
		if !contains(stderr, "[POLICY ERROR]") {
			t.Errorf("Expected policy error, got: %s", string(stderr))
		}
		_ = stdout
	})

	t.Run("Allowed Command Check", func(t *testing.T) {
		req := TestRequest{
			RequestID: []byte("0123456789abcdef"),
			Command:   "echo", // Allowed binary
			Args:      []string{"hello", "world"},
			Cwd:       "/",
		}
		stdout, stderr, exitCode, err := executeRequest("/tmp/cmd_proxy.sock", req)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		if exitCode != 0 {
			t.Errorf("Expected exit code 0, got %d", exitCode)
		}
		if !contains(stdout, "hello world") {
			t.Errorf("Expected output 'hello world', got: %s", string(stdout))
		}
		_ = stderr
	})

	t.Run("Environment Passing and Sanitization Check", func(t *testing.T) {
		req := TestRequest{
			RequestID: []byte("0123456789abcdef"),
			Command:   "env", // Allowed binary
			Args:      []string{},
			Cwd:       "/",
			Env: []string{
				"Myenv=highfidelity",
				"AWS_SECRET_ACCESS_KEY=supersecret",
				"LD_PRELOAD=/tmp/malicious.so",
			},
		}
		stdout, _, exitCode, err := executeRequest("/tmp/cmd_proxy.sock", req)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		if exitCode != 0 {
			t.Errorf("Expected exit code 0, got %d", exitCode)
		}

		outStr := string(stdout)
		if !contains(stdout, "Myenv=highfidelity") {
			t.Errorf("Expected Myenv to be passed to execution environment, but missing in output: %s", outStr)
		}
		if contains(stdout, "AWS_SECRET_ACCESS_KEY") {
			t.Errorf("Expected AWS_SECRET_ACCESS_KEY to be sanitized, but found in environment: %s", outStr)
		}
		if contains(stdout, "LD_PRELOAD") {
			t.Errorf("Expected LD_PRELOAD to be sanitized, but found in environment: %s", outStr)
		}
	})

	t.Run("Disable Sanitization Flag Check", func(t *testing.T) {
		// Before spawning, let's stop the default daemon so we don't have socket binding conflicts.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()

		// Spawn a daemon instance with sanitization disabled
		cmdNoSan := exec.Command("./host-proxy", "-disable-sanitization")
		errNoSan := cmdNoSan.Start()
		if errNoSan != nil {
			t.Fatalf("Failed to start daemon: %v", errNoSan)
		}
		defer func() {
			_ = cmdNoSan.Process.Kill()
			_ = cmdNoSan.Wait()
		}()

		time.Sleep(100 * time.Millisecond)

		req := TestRequest{
			RequestID: []byte("0123456789abcdef"),
			Command:   "env",
			Args:      []string{},
			Cwd:       "/",
			Env: []string{
				"Myenv=highfidelity",
				"AWS_SECRET_ACCESS_KEY=supersecret",
				"LD_PRELOAD=/tmp/malicious.so",
			},
		}
		stdout, _, exitCode, err := executeRequest("/tmp/cmd_proxy.sock", req)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		if exitCode != 0 {
			t.Errorf("Expected exit code 0, got %d", exitCode)
		}

		outStr := string(stdout)
		if !contains(stdout, "Myenv=highfidelity") {
			t.Errorf("Expected Myenv to be passed to execution environment: %s", outStr)
		}
		if !contains(stdout, "AWS_SECRET_ACCESS_KEY=supersecret") {
			t.Errorf("Expected AWS_SECRET_ACCESS_KEY to pass through when sanitization is disabled: %s", outStr)
		}
		if !contains(stdout, "LD_PRELOAD=/tmp/malicious.so") {
			t.Errorf("Expected LD_PRELOAD to pass through when sanitization is disabled: %s", outStr)
		}

		// Re-spawn the default daemon for subsequent checks
		cmd = exec.Command("./host-proxy")
		if err := cmd.Start(); err != nil {
			t.Fatalf("Failed to restart default daemon: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	})

	t.Run("Malformed Frame Injection Check", func(t *testing.T) {
		conn, err := net.Dial("unix", "/tmp/cmd_proxy.sock")
		if err != nil {
			t.Fatalf("Failed to connect: %v", err)
		}
		defer conn.Close()

		// Write extremely large payload size prefix (0xFFFFFFFF)
		if err := binary.Write(conn, binary.BigEndian, uint32(0xFFFFFFFF)); err != nil {
			t.Fatalf("Failed to write corrupt frame: %v", err)
		}

		// Await read - connection should be dropped immediately without crashing daemon
		one := make([]byte, 1)
		_, err = conn.Read(one)
		if err != io.EOF {
			t.Errorf("Expected daemon to drop connection with EOF, got error: %v", err)
		}
	})

	t.Run("Bubblewrap Execution Sandbox Check", func(t *testing.T) {
		// Stop default daemon
		_ = cmd.Process.Kill()
		_ = cmd.Wait()

		// Spawn daemon with bubblewrap enabled
		cmdBwrap := exec.Command("./host-proxy", "-bwrap")
		errBwrap := cmdBwrap.Start()
		if errBwrap != nil {
			t.Fatalf("Failed to start daemon with bwrap: %v", errBwrap)
		}
		defer func() {
			_ = cmdBwrap.Process.Kill()
			_ = cmdBwrap.Wait()
		}()

		time.Sleep(100 * time.Millisecond)

		req := TestRequest{
			RequestID: []byte("0123456789abcdef"),
			Command:   "echo",
			Args:      []string{"bwrap-test-run"},
			Cwd:       "/",
		}
		stdout, _, exitCode, err := executeRequest("/tmp/cmd_proxy.sock", req)
		if err != nil {
			t.Fatalf("Request failed: %v", err)
		}

		// Exit code should be 0 because either bwrap succeeded or fallback succeeded!
		if exitCode != 0 {
			t.Errorf("Expected exit code 0, got %d", exitCode)
		}

		if !contains(stdout, "bwrap-test-run") {
			t.Errorf("Expected stdout to contain bwrap-test-run, got %s", string(stdout))
		}

		// Re-spawn default daemon
		cmd = exec.Command("./host-proxy")
		if err := cmd.Start(); err != nil {
			t.Fatalf("Failed to restart default daemon: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	})
}

func contains(b []byte, s string) bool {
	return strings.Contains(string(b), s)
}
