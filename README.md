# Secure-Multiprocessor-TCP-Server
Concurrent TCP client-server application in C and Python implementing a custom length-prefixed framing protocol (LEN:&lt;bytes>\n&lt;payload>), fork() multiprocessing, salted SHA-256 authentication (OpenSSL), expiring session tokens, brute-force account lockout, rate limiting, and persistent IP:port audit logging.
