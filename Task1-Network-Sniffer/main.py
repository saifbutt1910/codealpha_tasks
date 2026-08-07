from scapy.all import *
from datetime import datetime
import sys


packet_count = 0


def log_packet(message):
    with open("packet_log.txt", "a") as file:
        file.write(message + "\n")


def analyze_packet(packet):
    global packet_count

    packet_count += 1

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    protocol = "Other"

    if packet.haslayer(IP):

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        connection_info = f"{source_ip} -> {destination_ip}"

        print("\n===================================")
        print(f"Packet #{packet_count}")
        print(f"Time            : {timestamp}")
        print("===================================")

        print("Source IP       :", source_ip)
        print("Destination IP  :", destination_ip)

        if packet.haslayer(TCP):

            protocol = "TCP"

            connection_info = (
                f"{source_ip}:{packet[TCP].sport} -> "
                f"{destination_ip}:{packet[TCP].dport}"
            )

            print("Protocol        : TCP")
            print("Source Port     :", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif packet.haslayer(UDP):

            protocol = "UDP"

            connection_info = (
                f"{source_ip}:{packet[UDP].sport} -> "
                f"{destination_ip}:{packet[UDP].dport}"
            )

            print("Protocol        : UDP")
            print("Source Port     :", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        elif packet.haslayer(ICMP):

            protocol = "ICMP"

            print("Protocol        : ICMP")

        log_packet(
            f"{timestamp} | {connection_info} | {protocol}"
        )


# Help menu
if "--help" in sys.argv or "-h" in sys.argv:

    print("Network Sniffer")
    print()

    print("Usage:")
    print("    python main.py <protocol>")
    print()

    print("Available protocols:")
    print("    tcp")
    print("    udp")
    print("    icmp")
    print()

    print("Examples:")
    print("    python main.py tcp")
    print("    python main.py udp")
    print("    python main.py icmp")

    sys.exit()


# Check whether the user provided a protocol
if len(sys.argv) < 2:

    print("Usage: python main.py <tcp|udp|icmp>")
    sys.exit()


# Get protocol from command line
protocol_filter = sys.argv[1].lower()


# Validate protocol
valid_protocols = ["tcp", "udp", "icmp"]

if protocol_filter not in valid_protocols:

    print("Invalid protocol.")
    print("Please choose: tcp, udp, or icmp")

    sys.exit()


# Start the sniffer
print("===================================")
print("      Network Sniffer Started")
print(f"      Protocol Filter: {protocol_filter.upper()}")
print("===================================")


sniff(
    filter=protocol_filter,
    prn=analyze_packet,
    store=False
)