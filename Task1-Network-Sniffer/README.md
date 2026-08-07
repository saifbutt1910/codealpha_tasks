# Network Sniffer

A Python-based network sniffer built with Scapy for capturing, analyzing and logging network traffic.

## Description

This project captures live network packets and analyzes basic network communication. It allows users to filter traffic by protocol and inspect important information such as source and destination IP addresses, ports, protocols and timestamps.

The project was developed as part of a cybersecurity internship to practice network monitoring, packet analysis, Python programming and basic security investigation techniques.

## Features

- Capture live network packets
- Filter traffic by TCP, UDP or ICMP
- Display source IP addresses
- Display destination IP addresses
- Detect TCP, UDP and ICMP protocols
- Display source and destination ports for TCP and UDP traffic
- Add timestamps to captured packets
- Number captured packets
- Log captured network activity to `packet_log.txt`
- Accept protocol filters through command-line arguments
- Validate user input
- Provide a command-line help menu

## Technologies Used

- Python
- Scapy
- TCP/IP Networking
- PowerShell
- Git and GitHub

## Project Structure

```text
Task1-Network-Sniffer/
│
├── main.py
├── README.md
├── requirements.txt
├── .gitignore
└── screenshots/