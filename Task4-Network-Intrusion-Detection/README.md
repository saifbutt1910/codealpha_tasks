Network Intrusion Detection System (NIDS) — Suricata

Overview

This project demonstrates the deployment and basic testing of Suricata, an open-source Network Intrusion Detection System (NIDS), in a Kali Linux virtual machine.

The project covers:

- Suricata installation and configuration
- Network traffic monitoring using AF_PACKET
- Rule configuration
- Custom ICMP detection rule
- Configuration validation
- Service verification
- Controlled traffic testing
- Alert generation and verification

Environment

| Component | Details |
|---|---|
| Operating System | Kali Linux |
| Suricata | 8.0.6 |
| Virtualization | Oracle VirtualBox |
| Network Interface | eth0 |
| Capture Method | AF_PACKET |
| Detection Type | Network Intrusion Detection |

Project Structure

Task4-Network-Intrusion-Detection/
│
├── README.md
│
├── configs/
│   └── suricata-config.txt
│
├── rules/
│   └── local.rules
│
└── screenshots/
    ├── suricata-running.png
    └── suricata-alert.png