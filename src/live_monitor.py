
import subprocess
import threading
from collections import Counter, defaultdict, deque
from time import time


class LiveMonitor:
    def __init__(self):
        self.lock = threading.Lock()
        self.process = None
        self.capture_thread = None
        self.running = False
        self.interface = "wlan0"
        self.reset()

    def reset(self):
        with self.lock:
            self.total_packets = 0
            self.total_bytes = 0
            self.protocols = Counter()
            self.sources = Counter()
            self.destinations = Counter()
            self.packets = deque(maxlen=100)
            self.alerts = deque(maxlen=50)
            self.syn_activity = defaultdict(deque)

    def process_line(self, line):
        fields = line.rstrip("\n").split("|")
        fields += [""] * max(0, 14 - len(fields))

        try:
            timestamp = float(fields[0]) if fields[0] else time()
            length = int(fields[1]) if fields[1] else 0
        except ValueError:
            return

        ipv4_src, ipv4_dst = fields[2], fields[3]
        ipv6_src, ipv6_dst = fields[4], fields[5]
        protocol_stack = fields[6].lower()

        source = ipv4_src or ipv6_src
        destination = ipv4_dst or ipv6_dst

        tcp_src, tcp_dst = fields[7], fields[8]
        tcp_syn = fields[9].lower()
        udp_src, udp_dst = fields[10], fields[11]
        arp_src, arp_dst = fields[12], fields[13]

        source_port = None
        destination_port = None

        if "arp" in protocol_stack:
            protocol = "ARP"
            source = arp_src or source or "Unknown"
            destination = arp_dst or destination or "Unknown"

        elif "tcp" in protocol_stack:
            protocol = "TCP"
            source_port = int(tcp_src) if tcp_src.isdigit() else None
            destination_port = int(tcp_dst) if tcp_dst.isdigit() else None

        elif "udp" in protocol_stack:
            protocol = "UDP"
            source_port = int(udp_src) if udp_src.isdigit() else None
            destination_port = int(udp_dst) if udp_dst.isdigit() else None

        elif "icmpv6" in protocol_stack:
            protocol = "ICMPv6"

        elif "icmp" in protocol_stack:
            protocol = "ICMP"

        elif "ipv6" in protocol_stack:
            protocol = "IPv6"

        elif "ip" in protocol_stack:
            protocol = "IP"

        else:
            protocol = "OTHER"

        source = source or "Unknown"
        destination = destination or "Unknown"

        record = {
            "time": timestamp,
            "source": source,
            "destination": destination,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "length": length
        }

        with self.lock:
            self.total_packets += 1
            self.total_bytes += length
            self.protocols[protocol] += 1
            self.sources[source] += 1
            self.destinations[destination] += 1
            self.packets.appendleft(record)

            # Educational SYN-scan heuristic:
            # Five distinct destination ports within ten seconds.
            if protocol == "TCP" and tcp_syn in ("true", "1"):
                activity = self.syn_activity[source]
                activity.append((timestamp, destination_port))

                while activity and timestamp - activity[0][0] > 10:
                    activity.popleft()

                distinct_ports = {
                    port for _, port in activity if port is not None
                }

                if len(distinct_ports) >= 5:
                    already_alerted = any(
                        alert["source"] == source
                        and timestamp - alert["time"] < 30
                        for alert in self.alerts
                    )

                    if not already_alerted:
                        self.alerts.appendleft({
                            "time": timestamp,
                            "severity": "HIGH",
                            "source": source,
                            "message": (
                                "Possible SYN scan: "
                                f"{len(distinct_ports)} destination ports "
                                "within 10 seconds"
                            )
                        })

    def capture_loop(self, process):
        try:
            for line in process.stdout:
                if not line.strip():
                    continue
                self.process_line(line)

        except (OSError, ValueError):
            pass

        finally:
            with self.lock:
                if self.process is process:
                    self.running = False

    def start(self, interface="wlan0"):
        with self.lock:
            if self.running:
                return False

        self.reset()

        command = [
            "tshark",
            "-l",
            "-n",
            "-i", interface,
            "-T", "fields",
            "-E", "separator=|",
            "-E", "occurrence=f",
            "-e", "frame.time_epoch",
            "-e", "frame.len",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "ipv6.src",
            "-e", "ipv6.dst",
            "-e", "frame.protocols",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "tcp.flags.syn",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "arp.src.proto_ipv4",
            "-e", "arp.dst.proto_ipv4"
        ]

        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1
        )

        with self.lock:
            self.process = process
            self.interface = interface
            self.running = True

        self.capture_thread = threading.Thread(
            target=self.capture_loop,
            args=(process,),
            daemon=True
        )
        self.capture_thread.start()

        return True

    def stop(self):
        with self.lock:
            process = self.process
            self.running = False

        if process and process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=2)

        with self.lock:
            if self.process is process:
                self.process = None

        return True

    def get_stats(self):
        with self.lock:
            return {
                "running": self.running,
                "interface": self.interface,
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "protocols": dict(self.protocols),
                "sources": dict(self.sources.most_common(10)),
                "destinations": dict(self.destinations.most_common(10)),
                "packets": list(self.packets),
                "alerts": list(self.alerts)
            }


live_monitor = LiveMonitor()
