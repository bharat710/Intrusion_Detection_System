# Assignment3 Intrusion Detection System

## Overview

This project implements a lightweight Network Intrusion Detection and Prevention System (NIDPS) that monitors network traffic, detects potential port scanning and OS fingerprinting attacks, and automatically blocks suspicious IP addresses using iptables. The IDS is developed in Python and makes extensive use of the Scapy library for packet sniffing and crafting. A complementary testing script is included to simulate various network traffic scenarios including both benign and malicious patterns for thorough validation of the IDS.

---

## Features

- **Real-Time Packet Monitoring:**  
  Utilizes Scapy's asynchronous packet sniffing (using `AsyncSniffer`) to capture TCP packets across chosen or all available network interfaces.

- **Intrusion Detection:**  
  - **Port Scan Detection:**  
    Monitors incoming traffic for patterns that suggest sequential port scanning or distributed horizontal scans within defined time windows.
  - **OS Fingerprinting Detection:**  
    Detects malicious attempts to determine operating system details by analyzing different TCP flag combinations.

- **Automated Prevention:**  
  When an intrusion is detected, the event is logged and the offending IP is automatically blocked via iptables.

- **Interactive Menu Interface:**  
  Provides a user-friendly command-line menu for controlling the IDS (starting/stopping, viewing logs/status, and managing blocked IPs).

- **Traffic Generation for Testing:**  
  The test script includes an interactive menu for generating various traffic patterns, such as:
  - Normal traffic generation
  - SYN flood attacks
  - Port scans (sequential and random)
  - OS fingerprint probing with multiple TCP flag combinations
  - Complete TCP 3-way handshakes

---

## Assumptions

- The system runs on a Linux environment with iptables installed.
- Scripts are executed with root privileges to allow low-level network access and firewall rule modifications.
- Python and required libraries (e.g., Scapy) are installed.
- Network interfaces are properly configured and available on the host system.

---

## How It Works

1. **Initialization and Logging:**  
   - On startup, the IDS clears an existing log file and initializes various data structures for tracking network events.
   - It also detects available network interfaces, giving the option to monitor a single interface or all interfaces.

2. **Packet Sniffing:**  
   - The IDS captures TCP packets in real time using Scapy’s `AsyncSniffer`.
   - Each captured packet is processed to check for abnormal patterns indicative of port scans or OS fingerprinting.

3. **Intrusion Detection Mechanisms:**  
   - **Port Scanning:**  
     The system tracks the number of unique destination ports targeted by the same source IP within a designated time window. Once a threshold is exceeded (configurable via `PORT_SCAN_THRESH`), the IDS flags it as a port scan.
   - **OS Fingerprinting:**  
     It examines different TCP flag combinations observed within a short interval. If a diversity threshold is exceeded, it flags it as an OS fingerprinting attempt.

4. **Response Actions:**  
   - On detection of suspicious activity:
     - A detailed log is written into `/var/log/nidps.log`.
     - An iptables rule is immediately added to block the source IP from further communication.
   - These actions are reported via real-time console alerts.

5. **Testing Module:**  
   - The testing script (`test.py`) allows users to simulate normal and attack traffic through various options in its interactive menu.
   - It sends custom-crafted packets (e.g., SYN packets, OS fingerprint probes) and displays step-by-step progress messages.

## Sample Input and Output

### 1. IDS Detection of a Port Scan

#### **Test Script Input:**
- Run **Port Scan** option from `test.py` with parameters:
  - Start Port: `20`
  - End Port: `100`
  - Mode: `sequential`
  - Timeout: `1` second

#### **Expected Test Script Output:**
```
[*] Starting sequential port scan on 192.168.1.5 from port 20 to 100
  - Scanned 10/81 ports...
  - Scanned 20/81 ports...
  ...
[+] Port scan completed. Found 2 open ports
    Open ports: 80, 443
```

#### **Corresponding IDS Response:**
- The IDS detects that the same source IP has attempted connections to 6 or more different ports on 192.168.1.5 within the 15-second window. It then logs and blocks the IP:
```
ALERT: [2025-04-09 15:25:42] TYPE: PORT_SCAN, IP: 192.168.1.10, DETAILS: Port scan detected to 192.168.1.5 (6 ports in 15s) - Sequential scan, DURATION: 10.00s
Blocked IP: 192.168.1.10
```

### 2. IDS Detection of OS Fingerprinting

#### **Test Script Input:**
- Run **OS Fingerprint Probe** option from `test.py` with parameters:
  - Number of flag combinations: `5`
  - Interval: `0.5` seconds

#### **Expected Test Script Output:**
```
[*] OS fingerprinting will send 5 probes to 192.168.1.5:44 from source port 60000
  - Sending SYN scan probe on 192.168.1.5:44 from source port 60000
    No response received
  - Sending ACK scan probe on 192.168.1.5:44 from source port 60000
    Received response: <IP 192.168.1.5 ... >
  - Sending FIN scan probe on 192.168.1.5:44 from source port 60000
    No response received
  - Sending SYN-ACK scan probe on 192.168.1.5:44 from source port 60000
    Received response: <IP 192.168.1.5 ... >
  - Sending SYN-FIN scan probe on 192.168.1.5:44 from source port 60000
    No response received
[+] OS fingerprint probing completed with 5 flag combinations
```

#### **Corresponding IDS Response:**
- On receiving several packets with unusual TCP flag combinations (more than the configured threshold of 5 unique combinations within 20 seconds), the IDS logs and blocks the source:
```
ALERT: [2025-04-09 15:27:30] TYPE: OS_FINGERPRINT, IP: 192.168.1.10, DETAILS: OS fingerprinting detected against 192.168.1.5 (5 flag combinations in 20s), DURATION: 7.50s
Blocked IP: 192.168.1.10
```

### 3. Live Traffic Monitoring

#### **IDS Live Monitor Input:**
- In the IDS menu, select the **Live Traffic Monitor** option (Option 5).
- Choose a specific interface (e.g., `eth0`) or select **all interfaces**.

#### **Expected Live Monitor Output:**
Once enabled, the IDS displays real-time packet data as they are captured:
```
Starting live traffic monitor on eth0...
Press Ctrl+C to stop
192.168.1.10:34567 -> 192.168.1.5:80 [Flags: S]
192.168.1.20:45678 -> 192.168.1.5:443 [Flags: SA]
192.168.1.30:12345 -> 192.168.1.5:22 [Flags: A]
...
```
This output shows each packet’s source and destination along with the TCP flags. When live monitoring stops (via Ctrl+C), a confirmation is printed:
```
Live monitor stopped
```

---

## Implementation Details

### Libraries Used

- **Python Standard Libraries:**  
  - `os`, `sys`, `time`, `threading`, `subprocess`, `datetime` for operations, multi-threading, process handling, and timestamp logging.
  
- **Scapy:**  
  - For packet sniffing, crafting, and sending TCP/IP packets.  
  - Important functions/classes: `AsyncSniffer`, `sniff`, `IP`, `TCP`, `get_if_list`, `send`, `sr1`, `RandShort`.

- **Socket and ipaddress (in test.py):**  
  - `socket` and `ipaddress` help obtain the default IP and validate IP addresses.

### Key Functions and Their Uses

#### In `nidps.py`

- **Initialization (`NIDPS.__init__`):**  
  Sets up all data structures, obtains network interfaces, clears previous logs, and writes the startup message.

- **Starting the IDS (`NIDPS.start`):**  
  Activates asynchronous sniffers on selected network interfaces.

- **Packet Processing (`NIDPS._ids_callback`):**  
  Analyzes each packet for signs of port scanning and OS fingerprinting, then delegates to detection functions.

- **Port Scan Detection (`NIDPS._detect_port_scan`):**  
  Tracks connection attempts to multiple ports on the same host and flags excessive access within a time window.

- **OS Fingerprint Detection (`NIDPS._detect_os_fp`):**  
  Monitors TCP flag combinations to detect attempts at gathering operating system information.

- **Blocking Offenders (`NIDPS._block_ip`):**  
  Uses iptables commands to drop traffic from suspicious IP addresses.

#### In `test.py`

- **Normal Traffic Generation (`AttackSimulator.normal_traffic`):**  
  Sends regular TCP packets with ACK+PSH flags to simulate standard network activity.

- **SYN Flood Attack (`AttackSimulator.syn_flood`):**  
  Rapidly sends SYN packets to simulate a flood attack.

- **Port Scanning (`AttackSimulator.port_scan`):**  
  Scans a range of ports (sequentially or randomly) and reports open ports.

- **OS Fingerprint Probing (`AttackSimulator.os_fingerprint_probe`):**  
  Sends varied TCP flag probes to test OS fingerprint detection.

- **TCP Handshake Simulation (`AttackSimulator.tcp_handshake`):**  
  Emulates the TCP three-way handshake (with connection teardown) to test sequence completion.

- **Interactive Menu (`AttackSimulator.interactive_menu`):**  
  Provides a user-driven menu for generating different network traffic patterns.

---

## References

- **Scapy Official Documentation:** Detailed documentation for crafting, sending, and sniffing packets.  
- **iptables Documentation:** Information on using iptables for managing firewall rules on Linux.

---

This README provides an in-depth explanation of the IDS project, including full details on execution and expected results. The sample inputs and outputs demonstrate how the test script can generate various attack patterns and how the IDS is expected to respond, ensuring both functional clarity and ease of testing.