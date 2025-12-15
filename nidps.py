#!/usr/bin/env python3
"""
Network Intrusion Detection and Prevention System (NIDPS)
Monitors network traffic for port scanning and OS fingerprinting attempts
Automatically blocks suspicious IPs using iptables
"""

import os
import sys
import time
import threading
import subprocess
import datetime
from scapy.all import AsyncSniffer, sniff, IP, TCP, get_if_list, conf

# Default configuration parameters
LOG_PATH = "/var/log/nidps.log"  # Path to log file

# Detection thresholds
PORT_SCAN_THRESH = 6  # Number of different ports in window to trigger alert
PORT_SCAN_WINDOW = 15  # Time window in seconds for port scan detection
OS_FP_THRESH = 5  # Number of flag combinations in window to trigger alert
OS_FP_WINDOW = 20  # Time window in seconds for OS fingerprinting detection


def check_root():
    """Check if script is running with root privileges"""
    if os.geteuid() != 0:
        print("Error: This script must be run as root!")
        print("Try: sudo python3 nidps.py")
        sys.exit(1)


class NIDPS:
    """Network Intrusion Detection and Prevention System"""

    def __init__(self):
        """Initialize the NIDPS"""
        self.running = False
        self.sniffers = {}                  # AsyncSniffers for each interface
        self.port_rec = {}                  # port scan detection trackers - format: {src_ip: {dst_ip: [(port, timestamp), ...]}}
        self.fp_rec = {}                    # OS fingerprinting trackers
        self.blocked_ips = set()
        self.live_pkts = []                 # last 50 pkts seen by IDS
        self.lock = threading.Lock()
        self.active_interfaces = set()      # Currently monitored interfaces
        
        # Get available interfaces
        self.refresh_interfaces()
        
        # Clear log file on startup
        if not os.path.exists(os.path.dirname(LOG_PATH)):
            os.makedirs(os.path.dirname(LOG_PATH))
        open(LOG_PATH, "w").close()
        self._log_intrusion("SYSTEM", "0.0.0.0", "NIDPS started", 
                           datetime.datetime.now(), datetime.datetime.now())

    def refresh_interfaces(self):
        """Refresh the list of available interfaces"""
        self.interfaces = get_if_list()
        # Add 'all' option for monitoring all interfaces
        if 'all' not in self.interfaces:
            self.interfaces.append('all')

    def start(self, interface=None):
        """Start the IDS sniffer"""
        if self.running and (interface is None or interface in self.active_interfaces):
            print(f"IDS is already running on {'all interfaces' if 'all' in self.active_interfaces else interface}!")
            return False
            
        # If no interface specified, show options and prompt for choice
        if interface is None:
            self.show_interfaces()
            try:
                choice = int(input("Select interface number: "))
                if 1 <= choice <= len(self.interfaces):
                    interface = self.interfaces[choice-1]
                else:
                    print("Invalid selection.")
                    return False
            except ValueError:
                print("Please enter a valid number.")
                return False
                
        # Handle 'all' interfaces option
        if interface == 'all':
            interfaces_to_monitor = [iface for iface in self.interfaces if iface != 'all']
        elif interface not in self.interfaces:
            print(f"Interface {interface} not found.")
            return False
        else:
            interfaces_to_monitor = [interface]

        self.running = True
        
        try:
            for iface in interfaces_to_monitor:
                if iface in self.active_interfaces:
                    continue  # Skip already monitored interfaces
                
                print(f"Starting IDS on interface {iface}...")
                sniffer = AsyncSniffer(
                    iface=iface,
                    filter="tcp",
                    prn=self._ids_callback,
                    store=0
                )
                sniffer.start()
                self.sniffers[iface] = sniffer
                self.active_interfaces.add(iface)
            
            if interface == 'all':
                print("IDS is now running on all interfaces.")
            else:
                print(f"IDS is now running on interface {interface}.")
            return True
            
        except Exception as e:
            print(f"Failed to start IDS: {e}")
            self.stop(interface)
            return False

    def stop(self, interface=None):
        """Stop the IDS sniffer"""
        if not self.running:
            print("IDS is not running!")
            return

        # If no interface specified, stop all
        if interface is None or interface == 'all':
            interfaces_to_stop = list(self.active_interfaces)
            stop_message = "all interfaces"
        else:
            if interface not in self.active_interfaces:
                print(f"IDS is not running on {interface}!")
                return
            interfaces_to_stop = [interface]
            stop_message = f"interface {interface}"

        print(f"Stopping IDS on {stop_message}...")
        
        for iface in interfaces_to_stop:
            if iface in self.sniffers:
                self.sniffers[iface].stop(join=False)
                del self.sniffers[iface]
                self.active_interfaces.remove(iface)
        
        # If no more active interfaces, IDS is stopped
        if not self.active_interfaces:
            self.running = False
            
        print(f"IDS stopped on {stop_message}.")

    def _ids_callback(self, pkt):
        """Process each packet captured by the IDS"""
        if IP in pkt and TCP in pkt:
            with self.lock:
                # Extract packet information
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                dport = pkt[TCP].dport
                sport = pkt[TCP].sport
                flags = pkt[TCP].flags
                ts = datetime.datetime.now()

                # Add to live packet buffer (keep only last 50)
                self.live_pkts.append((ts, pkt))
                if len(self.live_pkts) > 50:
                    self.live_pkts.pop(0)

                # Skip packets from already blocked IPs
                if src_ip in self.blocked_ips:
                    return

                # Detect port scanning - now includes destination IP tracking
                self._detect_port_scan(src_ip, dst_ip, dport, ts)

                # Detect OS fingerprinting
                flag_subset = self._flag_subset(flags)
                if flag_subset:
                    self._detect_os_fp(src_ip, dst_ip, flag_subset, ts)

    def _detect_port_scan(self, src_ip, dst_ip, dport, ts):
        """Detect port scanning attempts - enhanced to track per destination IP"""
        # Initialize record for new source IP
        if src_ip not in self.port_rec:
            self.port_rec[src_ip] = {}
            
        # Initialize record for new destination IP
        if dst_ip not in self.port_rec[src_ip]:
            self.port_rec[src_ip][dst_ip] = []

        # Add port access to record
        self.port_rec[src_ip][dst_ip].append((dport, ts))

        # Remove records outside of time window for this destination
        window_start = ts - datetime.timedelta(seconds=PORT_SCAN_WINDOW)
        self.port_rec[src_ip][dst_ip] = [(p, t) for p, t in self.port_rec[src_ip][dst_ip] if t >= window_start]

        # Check for port scan patterns:
        # 1. First check for scans targeting multiple ports on the same destination
        ports = set(p for p, _ in self.port_rec[src_ip][dst_ip])
        if len(ports) >= PORT_SCAN_THRESH:
            # Get earliest timestamp in window
            start_ts = min(t for _, t in self.port_rec[src_ip][dst_ip])
            
            # Check scan type (sequential, random, etc.)
            scan_type = self._analyze_scan_type(sorted(ports))
            detail = f"Port scan detected to {dst_ip} ({len(ports)} ports in {PORT_SCAN_WINDOW}s) - {scan_type}"
            
            # Log and block
            self._log_intrusion("PORT_SCAN", src_ip, detail, start_ts, ts)
            self._block_ip(src_ip)
            
            # Clear records for this IP
            del self.port_rec[src_ip]
            return
        
        # 2. Check for distributed port scans (same port to multiple destinations)
        # Count how many different destinations this source has tried to connect to
        total_destinations = len(self.port_rec[src_ip])
        if total_destinations >= 5:  # Threshold for potential horizontal scan
            # Count total ports tried across all destinations
            total_ports = 0
            for dst in self.port_rec[src_ip]:
                total_ports += len(set(p for p, _ in self.port_rec[src_ip][dst]))
            
            # If scanning many destinations but relatively few ports per destination,
            # it might be a horizontal scan (same port(s) to multiple targets)
            if total_ports > 0 and total_destinations / total_ports > 0.5:
                earliest_ts = ts
                for dst in self.port_rec[src_ip]:
                    if self.port_rec[src_ip][dst]:
                        dst_earliest = min(t for _, t in self.port_rec[src_ip][dst])
                        if dst_earliest < earliest_ts:
                            earliest_ts = dst_earliest
                
                detail = f"Horizontal port scan detected ({total_destinations} hosts in {PORT_SCAN_WINDOW}s)"
                self._log_intrusion("HORIZONTAL_SCAN", src_ip, detail, earliest_ts, ts)
                self._block_ip(src_ip)
                del self.port_rec[src_ip]

    def _analyze_scan_type(self, ports):
        """Analyze the type of port scan based on port patterns"""
        if not ports or len(ports) < 3:
            return "Unknown scan"
            
        # Check for sequential scan (continuous range of ports)
        if self._is_sequential(ports):
            return "Sequential scan"
            
        # Check for common ports scan (well-known ports)
        common_ports = {80, 443, 22, 21, 25, 110, 143, 3306, 5432, 8080, 23, 3389}
        if sum(1 for p in ports if p in common_ports) / len(ports) > 0.5:
            return "Common ports scan"
            
        # Check for incremental scan (fixed interval between ports)
        if self._is_incremental(ports):
            return "Incremental scan"
            
        return "Random scan"
    
    def _is_sequential(self, ports):
        """Check if ports form a sequential series"""
        # Check for at least 3 consecutive ports in any subsequence
        seq_count = 1
        max_seq = 1
        for i in range(1, len(ports)):
            if ports[i] == ports[i-1] + 1:
                seq_count += 1
                max_seq = max(max_seq, seq_count)
            else:
                seq_count = 1
        
        # If at least half of ports are in a sequence, or there's a large sequential chunk
        return max_seq >= min(3, len(ports) / 2)
    
    def _is_incremental(self, ports):
        """Check if ports follow an incremental pattern (fixed step)"""
        if len(ports) < 4:
            return False
            
        # Calculate differences between consecutive ports
        diffs = [ports[i+1] - ports[i] for i in range(len(ports)-1)]
        
        # If at least 3 differences are the same, it might be an incremental scan
        diff_counts = {}
        for d in diffs:
            if d not in diff_counts:
                diff_counts[d] = 0
            diff_counts[d] += 1
            
            if diff_counts[d] >= 3:
                return True
                
        return False

    def _detect_os_fp(self, src_ip, dst_ip, combo, ts):
        """Detect OS fingerprinting attempts based on TCP flag combinations"""
        # Initialize record for new IP
        if src_ip not in self.fp_rec:
            self.fp_rec[src_ip] = {}
            
        if dst_ip not in self.fp_rec[src_ip]:
            self.fp_rec[src_ip][dst_ip] = []

        # Add flag combination to record
        self.fp_rec[src_ip][dst_ip].append((combo, ts))

        # Remove records outside of time window
        window_start = ts - datetime.timedelta(seconds=OS_FP_WINDOW)
        self.fp_rec[src_ip][dst_ip] = [(c, t) for c, t in self.fp_rec[src_ip][dst_ip] if t >= window_start]

        # Check if threshold is exceeded for this destination
        combos = set(c for c, _ in self.fp_rec[src_ip][dst_ip])
        if len(combos) >= OS_FP_THRESH:
            # Get earliest timestamp in window
            start_ts = min(t for _, t in self.fp_rec[src_ip][dst_ip])
            
            # Log and block
            detail = f"OS fingerprinting detected against {dst_ip} ({len(combos)} flag combinations in {OS_FP_WINDOW}s)"
            self._log_intrusion("OS_FINGERPRINT", src_ip, detail, start_ts, ts)
            self._block_ip(src_ip)
            
            # Clear records for this IP
            del self.fp_rec[src_ip]
            return
            
        # Check for OS fingerprinting across multiple destinations
        total_destinations = len(self.fp_rec[src_ip])
        if total_destinations >= 3:  # Threshold for multi-target fingerprinting
            total_combinations = 0
            for dst in self.fp_rec[src_ip]:
                total_combinations += len(set(c for c, _ in self.fp_rec[src_ip][dst]))
                
            if total_combinations >= OS_FP_THRESH:
                earliest_ts = ts
                for dst in self.fp_rec[src_ip]:
                    if self.fp_rec[src_ip][dst]:
                        dst_earliest = min(t for _, t in self.fp_rec[src_ip][dst])
                        if dst_earliest < earliest_ts:
                            earliest_ts = dst_earliest
                
                detail = f"Distributed OS fingerprinting detected ({total_destinations} hosts in {OS_FP_WINDOW}s)"
                self._log_intrusion("DISTRIBUTED_OS_FP", src_ip, detail, earliest_ts, ts)
                self._block_ip(src_ip)
                del self.fp_rec[src_ip]

    def _log_intrusion(self, itype, ip, detail, start_ts, end_ts):
        """Log intrusion to file"""
        duration = (end_ts - start_ts).total_seconds()
        log_entry = f"[{end_ts.strftime('%Y-%m-%d %H:%M:%S')}] "
        log_entry += f"TYPE: {itype}, IP: {ip}, DETAILS: {detail}, "
        log_entry += f"DURATION: {duration:.2f}s\n"
        
        with open(LOG_PATH, "a") as f:
            f.write(log_entry)
        
        print(f"ALERT: {log_entry.strip()}")

    def _block_ip(self, ip):
        """Block an IP using iptables"""
        if ip in self.blocked_ips:
            return  # Already blocked
        
        try:
            cmd = [
                "iptables", "-A", "INPUT", 
                "-s", ip, 
                "-j", "DROP", 
                "-m", "comment", 
                "--comment", "NIDPS"
            ]
            subprocess.run(cmd, check=True)
            self.blocked_ips.add(ip)
            print(f"Blocked IP: {ip}")
        except subprocess.CalledProcessError as e:
            print(f"Failed to block IP {ip}: {e}")

    def unblock_ip(self, ip):
        """Unblock a previously blocked IP"""
        if ip not in self.blocked_ips:
            print(f"IP {ip} is not blocked")
            return

        try:
            cmd = [
                "iptables", "-D", "INPUT", 
                "-s", ip, 
                "-j", "DROP", 
                "-m", "comment", 
                "--comment", "NIDPS"
            ]
            subprocess.run(cmd, check=True)
            self.blocked_ips.remove(ip)
            print(f"Unblocked IP: {ip}")
        except subprocess.CalledProcessError as e:
            print(f"Failed to unblock IP {ip}: {e}")

    def clear_blocks(self):
        """Clear all IP blocks created by NIDPS"""
        # Find all NIDPS rules
        try:
            cmd = ["iptables", "-L", "INPUT", "--line-numbers"]
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            
            # Parse output to find rule numbers with NIDPS comment
            rules = []
            for line in result.stdout.splitlines():
                if "NIDPS" in line:
                    # Extract the rule number
                    parts = line.split()
                    if parts and parts[0].isdigit():
                        rules.append(int(parts[0]))
            
            # Delete rules in reverse order to avoid index shifting
            for rule_num in sorted(rules, reverse=True):
                subprocess.run(["iptables", "-D", "INPUT", str(rule_num)], check=True)
            
            self.blocked_ips.clear()
            print(f"Cleared {len(rules)} IP blocks")
        except subprocess.CalledProcessError as e:
            print(f"Failed to clear IP blocks: {e}")

    def _flag_subset(self, flags):
        """Extract relevant TCP flags for OS fingerprinting detection"""
        # Convert flags to string for easier manipulation
        flags_str = str(flags)
        
        # Extract SYN, ACK, FIN, RST, PSH, URG flags
        subset = ""
        if "S" in flags_str:
            subset += "S"
        if "A" in flags_str:
            subset += "A"
        if "F" in flags_str:
            subset += "F"
        if "R" in flags_str:
            subset += "R"
        if "P" in flags_str:
            subset += "P"
        if "U" in flags_str:
            subset += "U"
        
        return subset if subset else None

    def _fmt(self, pkt):
        """Format packet information for display"""
        if IP in pkt and TCP in pkt:
            src = f"{pkt[IP].src}:{pkt[TCP].sport}"
            dst = f"{pkt[IP].dst}:{pkt[TCP].dport}"
            flags = pkt[TCP].flags
            return f"{src} -> {dst} [Flags: {flags}]"
        return str(pkt.summary())

    def live_monitor(self, interface=None, duration=0):
        """Display live traffic for a specified duration (0 = until Ctrl+C)"""
        # If no interface specified, show options and prompt for choice
        if interface is None:
            self.show_interfaces()
            try:
                choice = int(input("Select interface number for monitoring: "))
                if 1 <= choice <= len(self.interfaces):
                    interface = self.interfaces[choice-1]
                else:
                    print("Invalid selection.")
                    return
            except ValueError:
                print("Please enter a valid number.")
                return
                
        # Handle the 'all' interfaces option
        if interface == 'all':
            print("Live traffic monitoring on all interfaces...")
            print("Press Ctrl+C to stop")
            
            try:
                def pkt_callback(pkt):
                    if IP in pkt and TCP in pkt:
                        print(self._fmt(pkt))
                
                # Monitor all interfaces at once (no interface specified in sniff)
                if duration > 0:
                    sniff(filter="tcp", prn=pkt_callback, timeout=duration)
                else:
                    sniff(filter="tcp", prn=pkt_callback, store=0)
            except KeyboardInterrupt:
                print("\nStopping live monitor...")
            except Exception as e:
                print(f"Error in live monitoring: {e}")
            
            print("Live monitor stopped")
            return
                
        # Verify interface exists for individual interface monitoring
        if interface not in self.interfaces:
            print(f"Interface {interface} not found.")
            return
            
        print(f"Starting live traffic monitor on {interface}...")
        print("Press Ctrl+C to stop")
        
        try:
            # Define packet callback for live display
            def pkt_callback(pkt):
                if IP in pkt and TCP in pkt:
                    print(self._fmt(pkt))
            
            # Start sniffing
            if duration > 0:
                sniff(iface=interface, filter="tcp", prn=pkt_callback, timeout=duration)
            else:
                sniff(iface=interface, filter="tcp", prn=pkt_callback, store=0)
        except KeyboardInterrupt:
            print("\nStopping live monitor...")
        except Exception as e:
            print(f"Error in live monitoring: {e}")
        
        print("Live monitor stopped")

    def show_logs(self):
        """Display the intrusion logs"""
        if not os.path.exists(LOG_PATH):
            print("No log file found")
            return
            
        with open(LOG_PATH, "r") as f:
            logs = f.read()
            
        if not logs:
            print("No intrusions logged")
        else:
            print("\n===== INTRUSION LOG =====")
            print(logs)
            print("=========================\n")

    def show_blocks(self):
        """Display currently blocked IPs"""
        if not self.blocked_ips:
            print("No IPs currently blocked")
        else:
            print("\n===== BLOCKED IPs =====")
            for ip in sorted(self.blocked_ips):
                print(f"- {ip}")
            print("=======================\n")

    def show_interfaces(self):
        """Show available network interfaces"""
        # Refresh the interface list
        self.refresh_interfaces()
        
        print("\n===== AVAILABLE INTERFACES =====")
        for i, iface in enumerate(self.interfaces, 1):
            status = " (active)" if iface in self.active_interfaces or (iface == 'all' and len(self.active_interfaces) == len(self.interfaces) - 1) else ""
            print(f"{i}. {iface}{status}")
        print("================================\n")

    def show_status(self):
        """Show current IDS status"""
        status = "Running" if self.running else "Stopped"
        
        print("\n===== IDS STATUS =====")
        print(f"Status: {status}")
        print(f"Active Interfaces: {', '.join(self.active_interfaces) if self.active_interfaces else 'None'}")
        print(f"Blocked IPs: {len(self.blocked_ips)}")
        print("=====================\n")


def menu():
    """Display the command menu"""
    print("\n===== NIDPS MENU =====")
    print("1. Start IDS")
    print("2. Stop IDS")
    print("3. Show IDS status")
    print("4. Show interfaces")
    print("5. Live traffic monitor")
    print("6. Show intrusion logs")
    print("7. Show blocked IPs")
    print("8. Clear all IP blocks")
    print("9. Unblock specific IP")
    print("0. Exit")
    print("=====================\n")
    return input("Enter option: ")


def main():
    """Main program function"""
    # Check for root privileges
    check_root()
    
    # Create NIDPS instance
    nidps = NIDPS()
    
    # Main loop
    while True:
        option = menu()
        
        if option == "1":
            nidps.start()
        elif option == "2":
            nidps.stop()
        elif option == "3":
            nidps.show_status()
        elif option == "4":
            nidps.show_interfaces()
        elif option == "5":
            nidps.live_monitor()
        elif option == "6":
            nidps.show_logs()
        elif option == "7":
            nidps.show_blocks()
        elif option == "8":
            nidps.clear_blocks()
        elif option == "9":
            ip = input("Enter IP to unblock: ")
            nidps.unblock_ip(ip)
        elif option == "0":
            if nidps.running:
                nidps.stop()
            print("Exiting NIDPS...")
            sys.exit(0)
        else:
            print("Invalid option!")
        
        # Small delay to avoid CPU hogging
        time.sleep(0.5)


if __name__ == "__main__":
    main()