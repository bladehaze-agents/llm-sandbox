package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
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

type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func getTermSize() (uint16, uint16) {
	var ws winsize
	_, _, err := syscall.Syscall(syscall.SYS_IOCTL, uintptr(syscall.Stdin), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if err != 0 {
		return 24, 80 // Default fallback dimensions
	}
	return ws.Row, ws.Col
}

func hasStdin() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}

func generateUUID() []byte {
	uuid := make([]byte, 16)
	_, _ = rand.Read(uuid)
	return uuid
}

func main() {
	uuid := generateUUID()
	cmdName := filepath.Base(os.Args[0])
	args := os.Args[1:]

	cwd, err := os.Getwd()
	if err != nil {
		cwd = "/"
	}

	rows, cols := getTermSize()
	stdinPresent := hasStdin()

	req := Request{
		RequestID: uuid,
		Command:   cmdName,
		Args:      args,
		Cwd:       cwd,
		HasStdin:  stdinPresent,
		Rows:      rows,
		Cols:      cols,
		Env:       os.Environ(),
	}

	conn, err := net.Dial("unix", "/tmp/cmd_proxy.sock")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[PROXY ERROR]: Cannot connect to host proxy daemon: %v\n", err)
		os.Exit(127)
	}
	defer conn.Close()

	jsonBytes, err := json.Marshal(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[PROXY ERROR]: Failed to serialize request: %v\n", err)
		os.Exit(127)
	}

	// Write length prefix (4 bytes Big-Endian)
	length := uint32(len(jsonBytes))
	if err := binary.Write(conn, binary.BigEndian, length); err != nil {
		fmt.Fprintf(os.Stderr, "[PROXY ERROR]: Failed to send request length: %v\n", err)
		os.Exit(127)
	}

	// Write JSON body
	if _, err := conn.Write(jsonBytes); err != nil {
		fmt.Fprintf(os.Stderr, "[PROXY ERROR]: Failed to send request body: %v\n", err)
		os.Exit(127)
	}

	// If stdin is present, stream os.Stdin to the socket in the background
	if stdinPresent {
		go func() {
			_, _ = io.Copy(conn, os.Stdin)
			if unixConn, ok := conn.(*net.UnixConn); ok {
				_ = unixConn.CloseWrite()
			}
		}()
	}

	// Read loop for streaming frames from host daemon
	headerBuf := make([]byte, 21)
	for {
		_, err := io.ReadFull(conn, headerBuf)
		if err != nil {
			if err == io.EOF {
				break
			}
			fmt.Fprintf(os.Stderr, "[PROXY ERROR]: Read header error: %v\n", err)
			os.Exit(1)
		}

		streamType := headerBuf[0]
		// headerBuf[1:17] is RequestID (UUID)
		payloadLen := binary.BigEndian.Uint32(headerBuf[17:21])

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
				fmt.Fprintf(os.Stderr, "[PROXY ERROR]: Read payload error: %v\n", err)
				os.Exit(1)
			}
		}

		switch streamType {
		case 0x01: // STDOUT
			_, _ = os.Stdout.Write(payload)
			_ = os.Stdout.Sync()
		case 0x02: // STDERR
			_, _ = os.Stderr.Write(payload)
			_ = os.Stderr.Sync()
		case 0x03: // EXIT CODE
			if len(payload) >= 4 {
				exitCode := int32(binary.BigEndian.Uint32(payload[:4]))
				os.Exit(int(exitCode))
			}
			os.Exit(1)
		default:
			fmt.Fprintf(os.Stderr, "[PROXY ERROR]: Unknown stream type: %d\n", streamType)
			os.Exit(1)
		}
	}

	os.Exit(1) // Fallback if EOF reached without exit code frame
}
