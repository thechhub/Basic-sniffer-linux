Basic Network Sniffer (Python)

This project is a simple, beginner-friendly network sniffer written in Python.
It captures live network traffic using raw sockets and extracts key information from IPv4 packets.

Perfect for learning:

How raw packets look on the wire

How Ethernet and IP headers are structured

How packet sniffers work at a low level

Basics of network forensics & cybersecurity

Features

Captures all network traffic passing through the machine

Parses Ethernet and IPv4 headers

Displays:

IP version

Header length

Protocol number

Source IP

Destination IP

Lightweight, dependency-free, and easy to modify

Requirements

Python 3.x

Admin/root privileges (required for raw sockets)

Works on Linux/macOS

Windows requires extra configuration due to raw socket restrictions

Usage

Save the script as sniffer.py

Run it using root privileges:

sudo python3 sniffer.py


You should see live packets printed in real time:

----- IP Packet -----
Version:        4
Header Length:  20 bytes
Protocol:       6
Source IP:      192.168.1.5
Destination IP: 172.217.164.110
----------------------


Press CTRL + C to stop the sniffer.

How It Works

This sniffer uses:

AF_PACKET raw socket to capture packets at Layer 2

struct.unpack to decode binary packet headers

inet_ntoa to convert raw bytes into readable IP addresses

It grabs the raw Ethernet frame → checks if it’s IPv4 → extracts the IP header → prints useful info.

Why This Project Matters

Building a sniffer helps you understand:

Low-level network structures

Why tools like Wireshark work

How protocols are encoded

Basics of intrusion detection and packet analysis

It’s also a great foundation for:

Writing your own firewall

Building a custom IDS/IPS

Creating packet loggers

Learning ethical hacking
