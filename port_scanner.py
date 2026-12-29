import socket

from branding import banner, GREEN, YELLOW, RED, RESET

def scan_port(host, port):
    sock= socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    result = sock.connect_ex((host, port))
    sock.close()
    return result == 0

def ask_port(question, lowest=1):
    """Keep asking until the user types a valid port number."""
    while True:
        answer = input(question).strip()
        if answer.isdecimal() and lowest <= int(answer) <= 65535:
            return int(answer)
        print(f"{YELLOW}Please enter a number from {lowest} to 65535.{RESET}")

def main():
    banner("Port Scanner")
    host = input("Enter target IP or hostname: ").strip()
    try:
        address = socket.gethostbyname(host) if host else ""
    except (OSError, UnicodeError):
        address = ""
    if not address:
        print(f"{RED}Could not find that computer. Check the IP or hostname.{RESET}")
        return
    start_port = ask_port("Enter start port: ")
    end_port = ask_port("Enter end port: ", lowest=start_port)

    print(f"Scanning {host}...")

    for port in range(start_port, end_port + 1):
        if scan_port(address, port):
            print(f"{GREEN}  - Port {port} is OPEN{RESET}")

    print("Scan finished.")

if __name__ == "__main__":
    main()
