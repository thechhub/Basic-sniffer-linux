import socket
import struct
# This script captures raw network packets and prints:
# - Source IP
# - Destination IP
# - Protocol
#
# It uses raw sockets, so you must run it with administrator/root permissions.
#

def main():
    # Create a raw socket to capture all packets
    # AF_PACKET   = low-level packet interface (Linux/Unix)
    # SOCK_RAW    = receive raw packets
    # ETH_P_ALL   = capture all Ethernet protocols (0x0003)
    try:
        sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except PermissionError:
        print("ERROR: You must run this script with sudo/root.")
        return

    print("[+] Sniffer started... Press CTRL + C to stop.\n")

    while True:
        # Receive raw packet
        raw_data, addr = sniffer.recvfrom(65535)

        # Extract Ethernet header (first 14 bytes)
        dest_mac, src_mac, eth_proto = struct.unpack('!6s6sH', raw_data[0:14])

        # Only process IPv4 packets (protocol number 0x0800)
        if eth_proto == 0x0800:

            # Extract IP header (20 bytes after Ethernet header)
            ip_header = raw_data[14:34]

            # Unpack IP header fields
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

            version_ihl = iph[0]
            version = version_ihl >> 4
            ihl = version_ihl & 0xF

            protocol = iph[6]
            src_ip = socket.inet_ntoa(iph[8])
            dst_ip = socket.inet_ntoa(iph[9])

            print("----- IP Packet -----")
            print(f"Version:        {version}")
            print(f"Header Length:  {ihl * 4} bytes")
            print(f"Protocol:       {protocol}")
            print(f"Source IP:      {src_ip}")
            print(f"Destination IP: {dst_ip}")
            print("----------------------\n")


if __name__ == "__main__":
    main()
