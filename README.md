# llm-sandbox: Secure High-Fidelity CLI Execution Proxy

A secure, transparent, high-fidelity CLI proxy system that enables an unprivileged process or agent inside an isolated sandbox to execute arbitrary host-level commands (like `git`, `npm`, `kubectl`, `python3`) over a Unix Domain Socket.

It preserves absolute interactive CLI fidelity (ANSI colors, terminal resizing, and `isatty` checks) while securing the host by dropping hazardous dynamic-linking variables, command hijacking paths, and filtering sensitive host credentials.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│               CLIENT / SANDBOX SIDE (Unprivileged Context)                  │
│                                                                             │
│                        LLM Agent / Shell / Subprocess                       │
│                                       │                                     │
│                                       ▼                                     │
│         cmd-shim (Invoked as 'git', 'npm', etc. via symlink/copy)           │
│           ├── 1. Discovers target command via os.Args[0]                    │
│           ├── 2. Captures cwd, terminal size, and stdin status              │
│           ├── 3. Attaches unique 16-byte Request UUID                       │
│           ├── 4. Forwards calling shell environment (sanitized on host)     │
│           └── 5. Connects to socket and streams binary frames               │
└───────────────────────────────────────┬─────────────────────────────────────┘
                                        │
                    Unix Domain Socket (/tmp/cmd_proxy.sock)
                                        │
┌───────────────────────────────────────▼─────────────────────────────────────┐
│                 HOST MACHINE (Trusted Execution Zone)                       │
│                                                                             │
│                       Host Proxy Daemon (host-proxy)                        │
│           ├── 1. Validates command against Command Policy Registry          │
│           ├── 2. Resolves target binary path via safe host PATH             │
│           ├── 3. Spawns process attached to a Pseudo-Terminal (PTY)         │
│           ├── 4. Performs security sanitization on incoming environment     │
│           └── 5. Multiplexes stdout, stderr, & exit codes back to client    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Technical Specifications & Features

* **Zero Sandbox Dependencies:** The `cmd-shim` is compiled as a static CGO-free Go executable (~1.5ms cold-start latency), requiring zero library dependencies inside the client sandbox environment.
* **Transparent Interception:** By symlinking command names (e.g., `/usr/bin/git -> cmd-shim`), calling tools execute the shim transparently with zero code changes.
* **Full Interactive Fidelity:** Spawns commands inside a pseudo-terminal (`creack/pty`) forcing `isatty()` checks to pass natively. Real-time streaming preserves terminal colors, progress bars, and tab-completions.
* **Safe Environment Forwarding:** Seamlessly passes safe caller environment variables (like `GIT_COMMITTER_NAME` or custom variables) through the proxy, while protecting the host by dropping:
  * Dynamic linker exploits (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, etc.)
  * Sandbox-defined search paths (`PATH`, `PYTHONPATH`, `NODE_PATH`, `PERL5LIB`, `RUBYLIB`)
  * `SUDO_*` privilege escalations
  * Sensitive host-level credentials matching secret/auth patterns (like `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, or `TOKEN`).
* **Frame Integrity Under Concurrency:** A robust 21-byte frame multiplexer header prevents concurrent executions from interleaving outputs or causing socket deadlocks.

---

## Wire Protocol Specification

Communication over `/tmp/cmd_proxy.sock` follows a length-prefixed binary multiplexing frame format.

### A. Initial Request Frame (Client → Host Daemon)
1. **Header (4 Bytes):** Big-endian `uint32` representing the byte length of the incoming JSON payload.
2. **Body (JSON):**
```json
{
  "request_id": [16, 241, 10, 201, 15, 88, 72, 90, 110, 12, 33, 44, 55, 66, 77, 88],
  "command": "git",
  "args": ["status", "--short"],
  "cwd": "/workspace/repo",
  "has_stdin": false,
  "rows": 24,
  "cols": 80,
  "env": ["Myenv=highfidelity", "TERM=xterm-256color"]
}
```
3. **Stdin Stream (Optional):** If `has_stdin` is `true`, raw stdin bytes follow immediately after the JSON body until EOF.

### B. Streaming Response Frames (Host Daemon → Client)
Each streaming response frame follows a 21-byte fixed header:
```
┌─────────────────┬───────────────────┬───────────────────┬──────────────────────────────────────────┐
│ Stream Type (1B)│ Request ID (16B)  │  Data Length (4B) │       Payload Bytes (0 to N bytes)       │
│  0x01 = STDOUT  │   UUID v4 bytes   │  Big-endian uint  │             Raw chunk data               │
│  0x02 = STDERR  │                   │                   │                                          │
│  0x03 = EXIT    │                   │                   │  [If EXIT: 4-byte big-endian exit code]  │
└─────────────────┴───────────────────┴───────────────────┴──────────────────────────────────────────┘
```

---

## Getting Started

### Prerequisites
* Go 1.21 or later

### Installation & Build
Clone the repository and compile the binaries:
```bash
# Build the client shim
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o cmd-shim shim/main.go

# Build the host proxy daemon
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o host-proxy daemon/main.go
```

### Running the Daemon
Start the daemon on the host:
```bash
./host-proxy
```
The daemon binds to `/tmp/cmd_proxy.sock` and is ready to receive requests.

---

## Testing

### Automated Unit & Integration Tests
Run the comprehensive Go unit/integration tests verifying policies, malformed headers, and security environment sanitization:
```bash
go test -v daemon_test.go
```

### Parallel Concurrency Stress Test
Run the parallel stress script which registers symlinks for `git` and `ls` to point to the `cmd-shim` and runs **50 concurrent worker threads** simultaneously to stress-test the socket multiplexing:
```bash
./stress_test.sh
```
