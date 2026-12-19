
from collections import Counter, defaultdict
from scapy.all import IP, TCP, UDP, ICMP, rdpcap


def analyze_pcap(file_path):
    packets = rdpcap(str(file_path))

    protocols = Counter()
    sources = Counter()
    destinations = Counter()
    ports = Counter()
    syn_scans = defaultdict(set)
    rows = []
    total_bytes = 0

    for index, packet in enumerate(packets, 1):
        if not packet.haslayer(IP):
            continue

        ip = packet[IP]
        src, dst = ip.src, ip.dst
        size = len(packet)
        total_bytes += size

        sources[src] += 1
        destinations[dst] += 1

        protocol = "OTHER"
        src_port = "-"
        dst_port = "-"
        flags = "-"

        if packet.haslayer(TCP):
            protocol = "TCP"
            layer = packet[TCP]
            src_port = layer.sport
            dst_port = layer.dport
            flags = str(layer.flags)

            if layer.flags & 0x02 and not layer.flags & 0x10:
                syn_scans[src].add(layer.dport)

        elif packet.haslayer(UDP):
            protocol = "UDP"
            layer = packet[UDP]
            src_port = layer.sport
            dst_port = layer.dport

        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        protocols[protocol] += 1

        if dst_port != "-":
            ports[str(dst_port)] += 1

        rows.append({
            "Packet": index,
            "Source": src,
            "Destination": dst,
            "Protocol": protocol,
            "Source Port": src_port,
            "Destination Port": dst_port,
            "Size": size,
            "Flags": flags
        })

    alerts = []

    for ip, scanned_ports in syn_scans.items():
        if len(scanned_ports) >= 5:
            alerts.append({
                "severity": "HIGH",
                "source": ip,
                "message": (
                    f"Possible SYN scan across "
                    f"{len(scanned_ports)} destination ports"
                )
            })

    return {
        "total_packets": len(packets),
        "ip_packets": len(rows),
        "total_bytes": total_bytes,
        "protocols": protocols,
        "sources": sources,
        "destinations": destinations,
        "ports": ports,
        "rows": rows,
        "alerts": alerts
    }

