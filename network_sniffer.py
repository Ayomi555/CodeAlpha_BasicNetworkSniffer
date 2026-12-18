
import csv
import os
from datetime import datetime

from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS, Raw, conf


# ==========================================
# CODEALPHA - BASIC NETWORK SNIFFER
# ==========================================

PROJECT_NAME = "CodeAlpha Basic Network Sniffer"

CAPTURE_DIR = "captures"
os.makedirs(CAPTURE_DIR, exist_ok=True)

CAPTURE_FILE = os.path.join(
    CAPTURE_DIR,
    f"network_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
)

packet_count = 0


# ==========================================
# DISPLAY PROJECT INFORMATION
# ==========================================

def display_banner():
    print("=" * 65)
    print("             CODEALPHA CYBERSECURITY PROJECT")
    print("                  BASIC NETWORK SNIFFER")
    print("=" * 65)

    print("Project: Network Packet Capture and Analysis")
    print("Library: Scapy")
    print("Mode: Authorized local network monitoring")
    print("-" * 65)


# ==========================================
# DETERMINE PACKET PROTOCOL
# ==========================================

def get_protocol(packet):

    if packet.haslayer(DNS):
        return "DNS"

    if packet.haslayer(ICMP):
        return "ICMP"

    if packet.haslayer(TCP):
        return "TCP"

    if packet.haslayer(UDP):
        return "UDP"

    if packet.haslayer(IP):
        return "IP"

    if packet.haslayer(IPv6):
        return "IPv6"

    return "OTHER"


# ==========================================
# EXTRACT PACKET INFORMATION
# ==========================================

def analyze_packet(packet):

    source_ip = "Unknown"
    destination_ip = "Unknown"
    source_port = "N/A"
    destination_port = "N/A"

    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    elif packet.haslayer(IPv6):
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    if packet.haslayer(TCP):
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif packet.haslayer(UDP):
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    protocol = get_protocol(packet)

    packet_size = len(packet)

    # Show only a small hexadecimal payload preview.
    # This avoids unnecessarily exposing private content.
    payload_preview = ""

    if packet.haslayer(Raw):
        payload_preview = bytes(
            packet[Raw].load[:48]
        ).hex()

    return {
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": packet_size,
        "payload_preview_hex": payload_preview
    }


# ==========================================
# SAVE PACKET INFORMATION TO CSV
# ==========================================

def save_packet(packet_data):

    file_exists = os.path.isfile(CAPTURE_FILE)

    with open(
        CAPTURE_FILE,
        mode="a",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=packet_data.keys()
        )

        if not file_exists:
            writer.writeheader()

        writer.writerow(packet_data)


# ==========================================
# DISPLAY CAPTURED PACKETS
# ==========================================

def process_packet(packet):

    global packet_count

    packet_count += 1

    data = analyze_packet(packet)

    print("\n" + "-" * 65)
    print(f"PACKET NUMBER: {packet_count}")
    print("-" * 65)

    print(f"Timestamp:          {data['timestamp']}")
    print(f"Source IP:          {data['source_ip']}")
    print(f"Destination IP:     {data['destination_ip']}")
    print(f"Protocol:           {data['protocol']}")
    print(f"Source Port:        {data['source_port']}")
    print(f"Destination Port:   {data['destination_port']}")
    print(f"Packet Size:        {data['packet_size']} bytes")

    if data["payload_preview_hex"]:
        print(
            "Payload Preview:    "
            + data["payload_preview_hex"]
        )
    else:
        print("Payload Preview:    No raw payload available")

    save_packet(data)


# ==========================================
# START PACKET CAPTURE
# ==========================================

def start_sniffer():

    display_banner()

    print("\nAvailable network interface:")
    print(conf.iface)

    print("\nThe application will capture IP traffic.")
    print("Press CTRL + C to stop packet capture.")

    input("\nPress ENTER to start capturing...")

    print("\n[+] Starting network packet capture...")
    print("[+] Waiting for packets...\n")

    try:

        sniff(
            filter="ip or ip6",
            prn=process_packet,
            store=False
        )

    except KeyboardInterrupt:

        print("\n\n[!] Packet capture stopped by user.")

    except Exception as error:

        print(f"\n[ERROR] {error}")
        print(
            "Check Npcap installation, network interface "
            "and administrator permissions."
        )

    finally:

        print("\n" + "=" * 65)
        print("                 CAPTURE SUMMARY")
        print("=" * 65)

        print(f"Total packets captured: {packet_count}")
        print(f"CSV report: {CAPTURE_FILE}")

        print("\nNetwork analysis completed.")


# ==========================================
# MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    start_sniffer()
