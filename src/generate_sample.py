
from scapy.all import IP, TCP, UDP, ICMP, wrpcap
from pathlib import Path

Path("samples").mkdir(exist_ok=True)

packets = []

# Synthetic TCP SYN traffic
for port in [21, 22, 23, 80, 443, 8080]:
    packets.append(
        IP(src="192.168.1.100", dst="192.168.1.10") /
        TCP(sport=45000, dport=port, flags="S")
    )

# Synthetic DNS-like UDP traffic
packets.append(
    IP(src="192.168.1.101", dst="192.168.1.10") /
    UDP(sport=53000, dport=53)
)

# Synthetic ICMP traffic
packets.append(
    IP(src="192.168.1.102", dst="192.168.1.10") /
    ICMP()
)

wrpcap("samples/sample.pcap", packets)

print("Sample capture generated successfully!")
print("Packets:", len(packets))
