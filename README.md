# NetSentry

### Real-Time Network Monitoring and Threat Detection Dashboard

NetSentry is a Python-based network monitoring and packet analysis application built for cybersecurity learning and network traffic investigation.

## Features

- Real-time network packet monitoring
- Live packet capture using TShark
- Offline PCAP analysis using Scapy
- Source and destination IP tracking
- Protocol statistics
- Suspicious SYN scan detection
- Packet Explorer dashboard
- PCAP file upload and analysis
- CSV report export

## Technologies

- Python
- Flask
- Scapy
- TShark
- Streamlit
- Pandas
- Plotly
- HTML, CSS, JavaScript

## Installation

Clone the repository:

    git clone https://github.com/mohit02005/NetSentry.git
    cd NetSentry

Create virtual environment:

    python3 -m venv venv
    source venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

Install TShark on Kali Linux:

    sudo apt install tshark -y

## Run NetSentry

Start the Flask dashboard:

    python server.py

Open in your browser:

    http://127.0.0.1:8504

## Generate Sample Traffic

    python src/generate_sample.py

## Detection Methodology

NetSentry flags sources sending SYN packets to five or more distinct destination ports.

This is a heuristic indicator, not confirmation of an attack.

## Responsible Use

Only monitor networks and devices you own or have explicit permission to monitor. Protect packet captures containing sensitive information.

## Author

Mohit Harish Sharma

GitHub: https://github.com/mohit02005

## License

MIT License. See LICENSE for details.
