# Secure Multiprocessor TCP Application Server

A concurrent TCP client-server application built in **C** (POSIX sockets + OpenSSL) and **Python** featuring a custom explicit length-prefixed framing protocol, `fork()`-based multiprocessing, salted SHA-256 authentication, expiring session tokens, abuse protection, and persistent audit logging.

> **Module:** IE2102 – Network Programming (Year 2, Semester 1 – 2026) | Sri Lanka Institute of Information Technology (SLIIT)  
> **Author:** `Peiris M. W. U. L. (IT24101541)`

---

## Core Features & Security Architecture

### 1. Custom Explicit Framing Protocol
* **Wire Format:** `LEN:<length>\n<payload>` (maximum payload size: `4096` bytes).
* Prevents TCP stream fragmentation and partial `recv()` boundary issues using a dedicated byte-by-byte header reader (`read_line()`) followed by bounded payload assembly.
* **Supported Commands:**
  * `REGISTER <username> <password>` — Validates alphanumeric/underscore usernames (`1–32` chars) and provisions an isolated user profile directory.
  * `LOGIN <username> <password>` — Verifies credentials and issues a 31-character alphanumeric session token (`OK 200 SID:1015 token:<token>`).
  * `LOGOUT <token>` — Validates active session state and invalidates the token on the server.
  * `QUIT` — Gracefully terminates the client connection.

### 2. Process-Per-Connection Concurrency (`fork()`)
* Uses POSIX `fork()` to spawn an isolated child process for each accepted TCP connection on port `50541`.
* Implements an asynchronous `SIGCHLD` signal handler (`waitpid(-1, NULL, WNOHANG)`) to reap terminated child processes and prevent zombie processes.

### 3. Cryptographic Authentication & Session Management
* **Salted Password Hashing:** Generates a per-user 8-character random salt and computes a 64-character hex `SHA-256` digest via OpenSSL (`libcrypto`) before writing `username:salt:hash` to storage.
* **Session Token Lifecycle:** Issues 31-character session tokens persisted with UNIX timestamps in `sessions.txt` and enforces a strict **300-second (5-minute) TTL** (`TOKEN_EXPIRY`).

### 4. Abuse Protection & Audit Logging
* **Brute-Force Account Lockout:** Tracks consecutive failed authentication attempts in `lockout.txt` and locks targeted accounts (`ERR 429 SID:1015 account locked`) for **300 seconds (5 minutes)** after **3 failed attempts**.
* **Request Rate Limiting:** Enforces a sliding 60-second window capping requests at `10` requests per minute (`ERR 429 SID:1015 rate limit exceeded`).
* **Persistent Audit Trail:** Logs every command, authentication result, and protocol error to `server_IT24101541.log` with timestamp, `IP:port`, worker `PID`, username, command, and outcome.

---

## Repository Structure

```text
├── Makefile                                      # Build configuration linking OpenSSL (-lssl -lcrypto)
├── src/
│   ├── server_1541.c                             # Multiprocess C TCP server (sockets, OpenSSL, session & abuse controls)
│   └── client_1541.py                            # Interactive Python TCP client with automatic LEN framing & token storage
└── docs/
    └── IE2102_Assignment_Report_IT24101541.docx   # Technical design report and test verification screenshots
