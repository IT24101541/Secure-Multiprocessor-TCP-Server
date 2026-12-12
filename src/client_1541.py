import socket

HOST = '127.0.0.1'
PORT =  50541
current_token = None

def send_command(command):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    payload = command.encode()
    length = len(payload)
    sock.send(f"LEN:{length}\n".encode())
    sock.send(payload)
    response = sock.recv(4096)
    sock.close()
    return response.decode().strip()

def main():
    global current_token
    print(f"Client ready. Server port {PORT}")

    while True:
        cmd = input("Enter command: ").strip()
        if cmd.lower() == 'quit':
            break

        original_cmd = cmd
        
        if cmd.upper() == 'LOGOUT' and current_token:
            cmd = f"LOGOUT {current_token}"

        response = send_command(cmd)
        print(f"Server: {response}")

        if response.startswith("OK") and "token:" in response:
            current_token = response.split("token:")[1].strip()
            print(f"Token saved: {current_token}")

        if original_cmd.upper() == 'LOGOUT':
            current_token = None

if __name__ == "__main__":
    main()