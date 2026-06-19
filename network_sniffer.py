import csv
import os
import sys
from datetime import datetime
from collections import deque
from typing import Optional

from colorama import Fore, Style, init as colorama_init
from scapy.all import ICMP, IP, Raw, TCP, UDP, get_if_list, get_if_addr, sniff
from scapy.error import Scapy_Exception

# Initialize colorama for cross-platform colored terminal output.
colorama_init(autoreset=True)

# Configuration constants for alert thresholds
SUSPICIOUS_WINDOW_SECONDS = 10
SUSPICIOUS_PACKET_THRESHOLD = 20
ALERT_COOLDOWN_SECONDS = 60

# Global state for packet counting, logging, and alerts
packet_counter: int = 0
protocol_counters: dict = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
header_printed: bool = False
csv_writer: Optional[csv.writer] = None
csv_file_handle: Optional[object] = None
alert_log_path: str = os.path.join(os.path.dirname(__file__), "alerts.log")
active_interface: Optional[str] = None
source_activity: dict = {}
last_alert_time: dict = {}


def prompt_user(prompt: str, default: Optional[str] = None) -> str:
    """Prompt user for input and handle interruption gracefully.
    
    Args:
        prompt: The input prompt to display.
        default: Default value if user enters empty string.
    
    Returns:
        User-entered value or default.
    
    Exits:
        Exits cleanly on Ctrl+C.
    """
    try:
        value = input(prompt).strip()
        return value if value else (default or "")
    except KeyboardInterrupt:
        print(Fore.RED + "\nInput canceled by user.")
        sys.exit(0)


def get_network_interfaces() -> list:
    """Retrieve network interfaces with friendly names and IP addresses.
    
    Attempts Windows-specific interface info first, then falls back to
    generic interface detection on other platforms.
    
    Returns:
        List of dicts with keys: 'iface' (Scapy name), 'name' (display name), 'ip'.
    """
    try:
        # Try platform-specific interface enumeration
        try:
            from scapy.arch.windows import get_windows_if_list
            windows_interfaces = get_windows_if_list()
        except (ImportError, AttributeError, Exception):
            windows_interfaces = []

        if windows_interfaces:
            return _parse_windows_interfaces(windows_interfaces)

        # Fallback: use generic interface enumeration
        return _parse_generic_interfaces(get_if_list())
    except Exception as error:
        print(Fore.RED + f"Failed to enumerate network interfaces: {error}")
        return []


def _parse_windows_interfaces(windows_interfaces: list) -> list:
    """Parse Windows-specific interface list into standard format."""
    details = []
    for interface_entry in windows_interfaces:
        iface_name = interface_entry.get('name') or interface_entry.get('iface') or ''
        friendly_name = interface_entry.get('description') or interface_entry.get('friendly_name') or iface_name
        ip_address = interface_entry.get('ip') or interface_entry.get('addr') or interface_entry.get('IPv4') or ''
        details.append({'iface': iface_name, 'name': friendly_name, 'ip': ip_address})
    return details


def _parse_generic_interfaces(interfaces: list) -> list:
    """Parse generic interface list with fallback IP resolution."""
    details = []
    for interface in interfaces:
        ip_address = ''
        try:
            ip_address = get_if_addr(interface) or ''
        except (OSError, AttributeError):
            # IP may not be resolvable on this interface
            pass
        details.append({'iface': interface, 'name': interface, 'ip': ip_address})
    return details


def choose_network_interface() -> str:
    """Display available network interfaces and prompt user to select one.
    
    Returns:
        The selected interface name as used by Scapy.
    
    Exits:
        If no interfaces are available.
    """
    interfaces = get_network_interfaces()

    if not interfaces:
        print(Fore.RED + "No network interfaces found. Cannot proceed.")
        sys.exit(1)

    print(Fore.CYAN + "\n=== Available Network Interfaces ===")
    for idx, interface_info in enumerate(interfaces, 1):
        iface_name = interface_info.get('iface', '')
        friendly_name = interface_info.get('name', '')
        ip_address = interface_info.get('ip', '')
        display_text = f"{friendly_name} ({iface_name})"
        if ip_address:
            display_text += f" - {ip_address}"
        print(f"{idx}) {display_text}")

    while True:
        choice = prompt_user(f"\nSelect an interface [1-{len(interfaces)}]: ")
        try:
            choice_num = int(choice)
            if 1 <= choice_num <= len(interfaces):
                selected_interface = interfaces[choice_num - 1]
                selected_iface_name = selected_interface.get('iface') or selected_interface.get('name')
                print(Fore.GREEN + f"Selected: {selected_interface.get('name')}\n")
                return selected_iface_name
            print(Fore.RED + f"Invalid selection. Please enter a number between 1 and {len(interfaces)}.")
        except ValueError:
            print(Fore.RED + "Invalid input. Please enter a valid number.")


def show_capture_menu() -> Optional[str]:
    """Display capture mode menu and return the selected BPF filter.
    
    Returns:
        BPF filter string, or None for capture all traffic.
    
    Exits:
        On user selection to exit.
    """
    print(Fore.CYAN + "\n=== Capture Modes ===")
    print("1) TCP traffic only")
    print("2) UDP traffic only")
    print("3) ICMP traffic only")
    print("4) All IP traffic")
    print("5) Custom BPF filter")
    print("6) Exit sniffer")

    while True:
        choice = prompt_user("Select mode [1-6]: ")
        if choice == "1":
            return "tcp"
        if choice == "2":
            return "udp"
        if choice == "3":
            return "icmp"
        if choice == "4":
            return None  # Capture all traffic
        if choice == "5":
            bpf_filter = prompt_user("Enter BPF filter (or press Enter for all traffic): ")
            return bpf_filter if bpf_filter else None
        if choice == "6":
            print(Fore.CYAN + "Exiting sniffer.")
            sys.exit(0)
        print(Fore.RED + f"Invalid selection. Please enter 1-6.")


def get_csv_file_path() -> str:
    """Prompt user for CSV output file path with sensible default.
    
    Returns:
        Absolute path to the CSV file.
    """
    default_filename = "packet_capture.csv"
    file_path = prompt_user(f"CSV log file [{default_filename}]: ", default_filename)
    return os.path.abspath(file_path)


def init_csv_logging(file_path: str) -> None:
    """Initialize CSV logging and write header row if file is new.
    
    Args:
        file_path: Absolute path to the CSV file.
    
    Raises:
        OSError: If file cannot be opened or created.
    """
    global csv_writer, csv_file_handle
    try:
        file_exists = os.path.exists(file_path)
        csv_file_handle = open(file_path, mode="a", newline="", encoding="utf-8")
        csv_writer = csv.writer(csv_file_handle)

        # Write header if file is new or empty
        if not file_exists or os.path.getsize(file_path) == 0:
            csv_writer.writerow([
                "timestamp", "interface", "packet_number", "protocol",
                "src_ip", "dst_ip", "src_port", "dst_port",
                "packet_size", "payload_preview",
            ])
            csv_file_handle.flush()

        print(Fore.GREEN + f"CSV log initialized: {file_path}")
    except OSError as error:
        print(Fore.RED + f"Cannot open CSV file '{file_path}': {error}")
        raise


def close_csv_logging() -> None:
    """Close the CSV log file cleanly."""
    global csv_file_handle, csv_writer
    try:
        if csv_file_handle:
            csv_file_handle.close()
    except OSError as error:
        print(Fore.RED + f"Warning: Could not close CSV file cleanly: {error}")
    finally:
        csv_file_handle = None
        csv_writer = None


def format_payload(packet) -> str:
    """Extract payload preview from packet (first 50 bytes in hex and ASCII).
    
    Args:
        packet: Scapy packet object.
    
    Returns:
        Formatted payload preview string, or empty string if no payload.
    """
    if not packet.haslayer(Raw):
        return ""

    raw_bytes = bytes(packet[Raw].load)
    payload_preview = raw_bytes[:50]
    hex_preview = payload_preview.hex()
    # Convert bytes to printable ASCII, replace non-printable with '.'
    ascii_preview = "".join(
        chr(byte) if 32 <= byte < 127 else "." for byte in payload_preview
    )
    return f"{hex_preview} | {ascii_preview}"


def print_table_header() -> None:
    """Print packet table header row (printed only once per session)."""
    global header_printed
    if header_printed:
        return

    header = "{:<5} {:<19} {:<8} {:<22} {:<22} {:<8} {}"
    separator = "{:-<5} {:-<19} {:-<8} {:-<22} {:-<22} {:-<8} {:-<}"
    print(Fore.WHITE + "\n" + header.format(
        "No.", "Timestamp", "Proto", "Source", "Destination", "Size", "Details"
    ))
    print(Fore.WHITE + separator.format("", "", "", "", "", "", ""))
    header_printed = True


def print_stats() -> None:
    """Display packet capture statistics with protocol breakdown and percentages."""
    total = max(packet_counter, 1)  # Avoid division by zero
    tcp_pct = (protocol_counters['TCP'] / total) * 100
    udp_pct = (protocol_counters['UDP'] / total) * 100
    icmp_pct = (protocol_counters['ICMP'] / total) * 100
    other_pct = (protocol_counters['OTHER'] / total) * 100

    print(Fore.CYAN + "\n=== Capture Statistics ===")
    print(Fore.CYAN + f"Total packets: {packet_counter}")
    print(Fore.GREEN + f"  TCP:  {protocol_counters['TCP']:>6} ({tcp_pct:>5.1f}%)")
    print(Fore.YELLOW + f"  UDP:  {protocol_counters['UDP']:>6} ({udp_pct:>5.1f}%)")
    print(Fore.MAGENTA + f"  ICMP: {protocol_counters['ICMP']:>6} ({icmp_pct:>5.1f}%)")
    print(Fore.RED + f"  OTHER: {protocol_counters['OTHER']:>5} ({other_pct:>5.1f}%)\n")


def reset_runtime_state() -> None:
    """Reset packet counts and UI state before starting a new capture session."""
    global packet_counter, protocol_counters, header_printed
    packet_counter = 0
    protocol_counters = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    header_printed = False


def log_packet_csv(timestamp: str, packet_no: int, interface: str, protocol: str,
                    src_ip: str, dst_ip: str, src_port: str, dst_port: str,
                    size: int, payload: str) -> None:
    """Write packet details to CSV log file.
    
    Args:
        timestamp: ISO format timestamp string.
        packet_no: Sequential packet number.
        interface: Network interface name.
        protocol: Protocol name (TCP, UDP, ICMP, OTHER).
        src_ip, dst_ip: Source and destination IP addresses.
        src_port, dst_port: Source and destination ports (empty for ICMP).
        size: Packet size in bytes.
        payload: Payload preview string.
    """
    if csv_writer is None:
        return
    try:
        csv_writer.writerow([
            timestamp, interface, packet_no, protocol,
            src_ip, dst_ip, src_port, dst_port, size, payload,
        ])
        csv_file_handle.flush()
    except OSError as error:
        print(Fore.RED + f"CSV write error: {error}")


def log_alert(message: str) -> None:
    """Append suspicious traffic alert to the persistent alert log.
    
    Args:
        message: Alert message to log.
    """
    try:
        with open(alert_log_path, mode="a", encoding="utf-8") as alert_file:
            alert_file.write(message + os.linesep)
    except OSError as error:
        print(Fore.RED + f"Cannot write to alert log: {error}")


def record_source_activity(src_ip: str) -> None:
    """Record source IP activity timestamp for anomaly detection.
    
    Args:
        src_ip: Source IP address to track.
    """
    now = datetime.now()
    # Get or create deque for this IP, then add current timestamp
    activity = source_activity.setdefault(src_ip, deque())
    activity.append(now)
    # Remove timestamps older than the suspicious window
    while activity and (now - activity[0]).total_seconds() > SUSPICIOUS_WINDOW_SECONDS:
        activity.popleft()


def detect_suspicious_traffic(src_ip: str) -> None:
    """Detect and alert if source IP exceeds packet threshold in short window.
    
    Args:
        src_ip: Source IP address to check.
    """
    activity = source_activity.get(src_ip, deque())
    if len(activity) < SUSPICIOUS_PACKET_THRESHOLD:
        return  # Below threshold, no alert needed

    now = datetime.now()
    last_alert = last_alert_time.get(src_ip)
    # Use cooldown to avoid spam alerts from same IP
    if last_alert and (now - last_alert).total_seconds() < ALERT_COOLDOWN_SECONDS:
        return

    message = (
        f"{now.strftime('%Y-%m-%d %H:%M:%S')} | ALERT: {src_ip} sent "
        f"{len(activity)} packets in {SUSPICIOUS_WINDOW_SECONDS}s (threshold: {SUSPICIOUS_PACKET_THRESHOLD}) "
        f"on {active_interface or 'unknown'}"
    )
    print(Fore.RED + "⚠️  " + message)
    log_alert(message)
    last_alert_time[src_ip] = now


def _get_protocol_color(protocol: str) -> str:
    """Return colorama color code for protocol type.
    
    Args:
        protocol: Protocol name (TCP, UDP, ICMP, OTHER, etc).
    
    Returns:
        Colorama Fore color constant.
    """
    if protocol == "TCP":
        return Fore.GREEN
    if protocol == "UDP":
        return Fore.YELLOW
    if protocol == "ICMP":
        return Fore.MAGENTA
    if protocol.startswith("OTHER"):
        return Fore.RED
    return Fore.WHITE


def _extract_packet_info(packet) -> tuple:
    """Extract protocol-specific information from packet.
    
    Returns:
        Tuple of (protocol_name, src_port, dst_port).
    """
    src_port = ""
    dst_port = ""
    protocol = "OTHER"

    if packet.haslayer(TCP):
        protocol = "TCP"
        tcp_layer = packet[TCP]
        src_port = str(tcp_layer.sport)
        dst_port = str(tcp_layer.dport)
    elif packet.haslayer(UDP):
        protocol = "UDP"
        udp_layer = packet[UDP]
        src_port = str(udp_layer.sport)
        dst_port = str(udp_layer.dport)
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    else:
        ip_layer = packet[IP]
        protocol = f"OTHER({ip_layer.proto})"

    return protocol, src_port, dst_port


def packet_callback(packet) -> None:
    """Process captured packet: extract info, display, log, and detect anomalies.
    
    Args:
        packet: Scapy packet object.
    """
    global packet_counter, protocol_counters

    # Skip non-IP packets
    if not packet.haslayer(IP):
        return

    packet_counter += 1
    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    # Extract protocol-specific information
    protocol, src_port, dst_port = _extract_packet_info(packet)
    protocol_counters[protocol.split('(')[0]] += 1  # Count base protocol

    # Prepare display data
    payload_preview = format_payload(packet)
    details = f"payload={payload_preview}" if payload_preview else ""
    packet_size = len(packet)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Display packet in table
    print_table_header()
    protocol_color = _get_protocol_color(protocol)
    src_addr = f"{src_ip}:{src_port}" if src_port else src_ip
    dst_addr = f"{dst_ip}:{dst_port}" if dst_port else dst_ip

    print(
        "{:<5} {}{:<19}{} {}{:<7}{} {:<22} {:<22} {:<8} {:<}".format(
            packet_counter,
            protocol_color, timestamp, Style.RESET_ALL,
            protocol_color, protocol, Style.RESET_ALL,
            src_addr, dst_addr, packet_size, details,
        )
    )

    # Log and analyze
    log_packet_csv(timestamp, packet_counter, active_interface, protocol,
                   src_ip, dst_ip, src_port, dst_port, packet_size, payload_preview)
    record_source_activity(src_ip)
    detect_suspicious_traffic(src_ip)

    # Print statistics periodically
    if packet_counter % 10 == 0:
        print_stats()


def run_capture(bpf_filter: Optional[str], iface: str) -> None:
    """Start packet capture session with filter and error handling.
    
    Args:
        bpf_filter: BPF filter string (None for all traffic).
        iface: Network interface to capture on.
    """
    global active_interface
    active_interface = iface
    reset_runtime_state()

    try:
        if bpf_filter:
            print(Fore.YELLOW + f"Starting capture: {bpf_filter} on {iface}")
            sniff(filter=bpf_filter, prn=packet_callback, store=False, iface=iface)
        else:
            print(Fore.YELLOW + f"Starting capture on {iface} (all traffic)")
            sniff(prn=packet_callback, store=False, iface=iface)
    except KeyboardInterrupt:
        print(Fore.CYAN + "\n✓ Capture stopped by user.")
    except OSError as error:
        print(Fore.RED + f"\nCapture failed: {error}")
        print(Fore.RED + "Ensure you have administrator/root privileges and Npcap (Windows) is installed.")
    except Scapy_Exception as error:
        print(Fore.RED + f"\nScapy error: {error}")
    except Exception as error:
        print(Fore.RED + f"\nUnexpected error: {type(error).__name__}: {error}")
    finally:
        print_stats()
        close_csv_logging()


def main() -> None:
    """Main application loop: interface selection, menu, capture, and analysis."""
    print(Fore.CYAN + "\n🔍 Cybersecurity Packet Sniffer")
    print(Fore.CYAN + "================================\n")

    try:
        selected_iface = choose_network_interface()
    except SystemExit:
        return

    while True:
        bpf_filter = show_capture_menu()
        csv_file = get_csv_file_path()

        try:
            init_csv_logging(csv_file)
        except OSError:
            print(Fore.RED + "Cannot create/open CSV file. Check the path and permissions, then try again.")
            continue

        run_capture(bpf_filter, selected_iface)

        continue_prompt = prompt_user("\nReturn to menu? [Y/n]: ", "Y")
        if continue_prompt.lower() != "y":
            print(Fore.CYAN + "\nGoodbye!")
            break


if __name__ == "__main__":
    main()
