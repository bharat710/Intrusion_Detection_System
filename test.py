#!/usr/bin/env python3
"""
menu driven test interface - Network Traffic Generator for IDS Testing

This script generates various network traffic patterns to test Intrusion Detection Systems (IDS).
It simulates both normal traffic and attack patterns using the Scapy library.

WARNING: Use only for authorized security testing and in controlled environments.
"""

import sys
import os
import time
import random
import socket
import ipaddress
from typing import List, Tuple, Optional

try:
    from scapy.all import IP, TCP, send, sr1, RandShort
except ImportError:
    print("Error: This script requires the Scapy library.")
    print("Install it with: pip install scapy")
    sys.exit(1)

# Check for root privileges
if os.geteuid() != 0:
    print("Error: This script requires root privileges.")
    print("Please run with sudo: sudo python3 attacker.py")
    sys.exit(1)

# Constants used for OS fingerprinting: use a fixed destination port and a fixed source port.
OS_FP_PROBE_PORT: int = 44
OS_FP_SRC_PORT: int = 60000


class AttackSimulator:
    """Class to handle various network traffic generation functions"""

    def __init__(self, src_ip: Optional[str] = None, dst_ip: Optional[str] = None) -> None:
        """Initialize with source and destination IPs if provided."""
        self.src_ip: str = src_ip or self._get_default_ip()
        self.dst_ip: Optional[str] = dst_ip

    def _get_default_ip(self) -> str:
        """Get the default IP address of the machine."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # The destination does not need to be reachable.
            s.connect(('10.255.255.255', 1))
            default_ip = s.getsockname()[0]
        except Exception:
            default_ip = '127.0.0.1'
        finally:
            s.close()
        return default_ip

    def validate_ip(self, ip_str: str) -> bool:
        """Validate if the given string is a valid IP address."""
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    def _create_base_packet(self, dst_port: int = 44, src_port: Optional[int] = None) -> Tuple[IP, TCP]:
        """Create a base IP/TCP packet."""
        if src_port is None:
            src_port = RandShort()
        ip_layer = IP(src=self.src_ip, dst=self.dst_ip)
        tcp_layer = TCP(sport=src_port, dport=dst_port)
        return ip_layer, tcp_layer

    def normal_traffic(self, dst_port: int = 44, count: int = 5, interval: float = 1.0) -> None:
        """Generate normal TCP traffic with ACK+PSH flags."""
        print(f"[*] Sending {count} normal TCP packets to {self.dst_ip}:{dst_port}")
        for i in range(count):
            ip_layer, tcp_layer = self._create_base_packet(dst_port)
            tcp_layer.flags = "AP"  # ACK + PSH flags
            packet = ip_layer / tcp_layer / ("Normal traffic payload " + "X" * 100)
            send(packet, verbose=False)
            print(f"  - Sent packet {i + 1}/{count}")
            time.sleep(interval)
        print("[+] Normal traffic generation completed")

    def syn_flood(self, dst_port: int = 44, count: int = 100, interval: float = 0.01) -> None:
        """Generate SYN flood attack."""
        print(f"[*] Launching SYN flood attack against {self.dst_ip}:{dst_port} ({count} packets)")
        for i in range(count):
            ip_layer, tcp_layer = self._create_base_packet(dst_port, src_port=RandShort())
            tcp_layer.flags = "S"  # SYN flag
            packet = ip_layer / tcp_layer
            send(packet, verbose=False)
            if i % 10 == 0:
                print(f"  - Sent {i}/{count} SYN packets")
            time.sleep(interval)
        print(f"[+] SYN flood attack completed ({count} packets sent)")

    def port_scan(self, start_port: int = 20, end_port: int = 100, mode: str = "sequential",
                  timeout: int = 1) -> None:
        """
        Perform port scanning.

        Args:
            start_port: The starting port number.
            end_port: The ending port number.
            mode: "sequential" or "random" scan.
            timeout: Timeout for each scan attempt.
        """
        ports = list(range(start_port, end_port + 1))
        if mode == "random":
            random.shuffle(ports)
        total_ports = len(ports)
        print(f"[*] Starting {mode} port scan on {self.dst_ip} from port {start_port} to {end_port}")
        open_ports = []
        for i, port in enumerate(ports):
            ip_layer, tcp_layer = self._create_base_packet(dst_port=port)
            tcp_layer.flags = "S"  # SYN flag
            packet = ip_layer / tcp_layer
            # Send the packet and wait for a response
            response = sr1(packet, timeout=timeout, verbose=False)
            if response is not None:
                if response.haslayer(TCP) and response.getlayer(TCP).flags & 0x12:  # SYN-ACK response
                    print(f"  - Port {port} is open")
                    open_ports.append(port)
                    # Send RST packet to close the connection properly
                    rst_packet = IP(src=self.src_ip, dst=self.dst_ip) / TCP(sport=tcp_layer.sport,
                                                                             dport=port, flags="R")
                    send(rst_packet, verbose=False)
            if i % 10 == 0:
                print(f"  - Scanned {i + 1}/{total_ports} ports...")
        print(f"[+] Port scan completed. Found {len(open_ports)} open ports")
        if open_ports:
            print(f"    Open ports: {', '.join(map(str, open_ports))}")

    def os_fingerprint_probe(self, count: int = 5, interval: float = 0.5) -> None:
        """
        Perform OS fingerprinting by sending TCP packets with various combinations of SYN, ACK, and FIN flags.
        
        The function sends combinations of SYN, ACK, and FIN flags to trigger 
        the NIDPS detection threshold. Default is 5 combinations but can be adjusted.
        
        Args:
            count: Number of different flag combinations to send
            interval: Time interval between probes in seconds
        """
        print(f"[*] Performing OS fingerprint probing against {self.dst_ip}:{OS_FP_PROBE_PORT}")
        
        # Flag combinations using only SYN, ACK, and FIN flags
        flag_combinations = [
            ("SYN scan", "S"),           # SYN
            ("ACK scan", "A"),           # ACK
            ("FIN scan", "F"),           # FIN
            ("SYN-ACK scan", "SA"),      # SYN-ACK
            ("SYN-FIN scan", "SF"),      # SYN-FIN 
            ("FIN-ACK scan", "FA"),      # FIN-ACK
            ("SYN-FIN-ACK scan", "SFA")  # SYN-FIN-ACK (all three flags)
        ]
        
        # Use only the requested number of combinations
        selected_combinations = flag_combinations[:count] if count <= len(flag_combinations) else flag_combinations
        
        for probe_name, flags in selected_combinations:
            # Use fixed source and destination ports for each probe
            ip_layer, tcp_layer = self._create_base_packet(OS_FP_PROBE_PORT, src_port=OS_FP_SRC_PORT)
            tcp_layer.flags = flags
            packet = ip_layer / tcp_layer
            print(f"  - Sending {probe_name} probe on {self.dst_ip}:{OS_FP_PROBE_PORT} from source port {OS_FP_SRC_PORT}")
            response = sr1(packet, timeout=1, verbose=False)
            if response is not None:
                print(f"    Received response: {response.summary()}")
            else:
                print("    No response received")
            time.sleep(interval)
        
        print(f"[+] OS fingerprint probing completed with {len(selected_combinations)} flag combinations")

    def tcp_handshake(self, dst_port: int = 44) -> None:
        """Perform a complete TCP 3-way handshake."""
        print(f"[*] Performing TCP 3-way handshake with {self.dst_ip}:{dst_port}")
        src_port = random.randint(1024, 65535)  # Use a fixed source port for the handshake
        # Step 1: Send SYN
        ip_layer, tcp_layer = self._create_base_packet(dst_port, src_port)
        tcp_layer.flags = "S"
        syn_packet = ip_layer / tcp_layer
        print("  - Step 1: Sending SYN packet")
        syn_ack = sr1(syn_packet, timeout=2, verbose=False)
        if syn_ack is None:
            print("    No SYN-ACK response received. Handshake failed.")
            return
        print("    Received SYN-ACK response")
        # Step 2: Send ACK packet
        ip_layer = IP(src=self.src_ip, dst=self.dst_ip)
        ack_packet = ip_layer / TCP(sport=src_port, dport=dst_port,
                                    flags="A", seq=tcp_layer.seq + 1,
                                    ack=syn_ack.seq + 1)
        print("  - Step 3: Sending ACK packet")
        send(ack_packet, verbose=False)
        # Optional: send data after handshake
        data_packet = ip_layer / TCP(sport=src_port, dport=dst_port,
                                     flags="PA", seq=tcp_layer.seq + 1,
                                     ack=syn_ack.seq + 1) / "Hello, Server!"
        print("  - Step 4: Sending data packet")
        send(data_packet, verbose=False)
        # Step 5: Close connection with FIN packet
        fin_packet = ip_layer / TCP(sport=src_port, dport=dst_port,
                                    flags="FA", seq=tcp_layer.seq + 15,
                                    ack=syn_ack.seq + 1)
        print("  - Step 5: Sending FIN-ACK packet to close connection")
        send(fin_packet, verbose=False)
        print("[+] TCP handshake sequence completed")

    def interactive_menu(self) -> None:
        """Display an interactive menu for the user."""
        while True:
            self._check_destination_ip()
            print("\n===== Network Traffic Generator Menu =====")
            print(f"Source IP: {self.src_ip}")
            print(f"Destination IP: {self.dst_ip}")
            print("\nSelect an option:")
            print("1. Generate normal traffic")
            print("2. Perform SYN flood attack")
            print("3. Perform port scan")
            print("4. Perform OS fingerprint probe")
            print("5. Perform TCP 3-way handshake")
            print("6. Change source IP")
            print("7. Change destination IP")
            print("8. Exit")
            choice = input("\nEnter your choice (1-8): ").strip()
            if choice == '1':
                port = int(input("Enter destination port [Default 44]: ") or "44")
                count = int(input("Enter number of packets to send [Default 5]: ") or "5")
                interval = float(input("Enter interval between packets in seconds [Default 1.0]: ") or "1.0")
                self.normal_traffic(port, count, interval)
            elif choice == '2':
                port = int(input("Enter destination port [Default 44]: ") or "44")
                count = int(input("Enter number of SYN packets to send [Default 100]: ") or "100")
                interval = float(input("Enter interval between packets in seconds [Default 0.01]: ") or "0.01")
                self.syn_flood(port, count, interval)
            elif choice == '3':
                start_port = int(input("Enter starting port [Default 20]: ") or "20")
                end_port = int(input("Enter ending port [Default 100]: ") or "100")
                mode = input("Scan mode (sequential/random) [Default sequential]: ").strip().lower() or "sequential"
                if mode not in ["sequential", "random"]:
                    mode = "sequential"
                timeout = int(input("Enter timeout in seconds [Default 1]: ") or "1")
                self.port_scan(start_port, end_port, mode, timeout)
            elif choice == '4':
                count = int(input("Enter number of different flag combinations [Default 5]: ") or "5")
                interval = float(input("Enter interval between probes in seconds [Default 0.5]: ") or "0.5")
                print(f"[*] OS fingerprinting will send {count} probes to {self.dst_ip}:{OS_FP_PROBE_PORT} from source port {OS_FP_SRC_PORT}")
                self.os_fingerprint_probe(count, interval)
            elif choice == '5':
                port = int(input("Enter destination port [Default 44]: ") or "44")
                self.tcp_handshake(port)
            elif choice == '6':
                new_src_ip = input(f"Enter new source IP (current: {self.src_ip}): ").strip()
                if new_src_ip and self.validate_ip(new_src_ip):
                    self.src_ip = new_src_ip
                    print(f"Source IP changed to {self.src_ip}")
                else:
                    print("Invalid IP address. Source IP not changed.")
            elif choice == '7':
                new_dst_ip = input(f"Enter new destination IP (current: {self.dst_ip}): ").strip()
                if new_dst_ip and self.validate_ip(new_dst_ip):
                    self.dst_ip = new_dst_ip
                    print(f"Destination IP changed to {self.dst_ip}")
                else:
                    print("Invalid IP address. Destination IP not changed.")
            elif choice == '8':
                print("Exiting...")
                break
            else:
                print("Invalid choice. Please try again.")

    def _check_destination_ip(self) -> None:
        """Ensure a valid destination IP is set; if not, prompt the user."""
        while not self.dst_ip:
            ip_input = input("Enter destination IP address: ").strip()
            if self.validate_ip(ip_input):
                self.dst_ip = ip_input
                print(f"Destination IP set to {self.dst_ip}")
            else:
                print("Invalid IP address. Please try again.")


def main() -> None:
    """Main function to run the interactive traffic generator."""
    simulator = AttackSimulator()
    simulator.interactive_menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nProgram interrupted by user. Exiting...")
        sys.exit(0)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)