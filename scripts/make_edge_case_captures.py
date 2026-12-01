"""Generate sanitized edge-case PCAP test captures in samples/test_cases/."""

from __future__ import annotations

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP, fragment
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

OUT_DIR = Path(__file__).resolve().parents[1] / "samples" / "test_cases"
SRC_MAC = "02:00:00:00:00:10"
DST_MAC = "02:00:00:00:00:20"


def _eth(pkt, ts: float):
    frame = Ether(src=SRC_MAC, dst=DST_MAC) / pkt
    frame.time = ts
    return frame


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    base_ts = 1700001000.0

    # 1. Fragmented IPv4 packets
    big_ip = IP(src="192.0.2.10", dst="192.0.2.20", id=4242) / UDP(sport=5000, dport=5001) / Raw(load=b"A" * 2000)
    frags = [ _eth(f, base_ts + i * 0.001) for i, f in enumerate(fragment(big_ip, fragsize=600)) ]
    wrpcap(str(OUT_DIR / "ipv4-fragmented.pcap"), frags)

    # 2. IPv6 traffic (TCP, ICMPv6, DNS over IPv6)
    v6_pkts = [
        _eth(IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest(id=1, seq=1), base_ts + 0.1),
        _eth(IPv6(src="2001:db8::2", dst="2001:db8::1") / ICMPv6EchoReply(id=1, seq=1), base_ts + 0.11),
        _eth(IPv6(src="2001:db8::1", dst="2001:db8::53") / UDP(sport=54000, dport=53) / DNS(id=0x1111, rd=1, qd=DNSQR(qname="v6.example.test", qtype="AAAA")), base_ts + 0.2),
        _eth(IPv6(src="2001:db8::1", dst="2001:db8::80") / TCP(sport=54001, dport=443, flags="S", seq=100), base_ts + 0.3),
    ]
    wrpcap(str(OUT_DIR / "ipv6-traffic.pcap"), v6_pkts)

    # 3. DNS failures & unanswered queries
    dns_pkts = [
        _eth(IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=51001, dport=53) / DNS(id=0x2001, rd=1, qd=DNSQR(qname="ok.example.test")), base_ts + 1.0),
        _eth(IP(src="198.51.100.53", dst="192.0.2.10") / UDP(sport=53, dport=51001) / DNS(id=0x2001, qr=1, rcode=0, qd=DNSQR(qname="ok.example.test"), an=DNSRR(rrname="ok.example.test", rdata="203.0.113.5")), base_ts + 1.02),
        _eth(IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=51002, dport=53) / DNS(id=0x2002, rd=1, qd=DNSQR(qname="missing.example.test")), base_ts + 1.1),
        _eth(IP(src="198.51.100.53", dst="192.0.2.10") / UDP(sport=53, dport=51002) / DNS(id=0x2002, qr=1, rcode=3, qd=DNSQR(qname="missing.example.test")), base_ts + 1.13),
        _eth(IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=51003, dport=53) / DNS(id=0x2003, rd=1, qd=DNSQR(qname="servfail.example.test")), base_ts + 1.2),
        _eth(IP(src="198.51.100.53", dst="192.0.2.10") / UDP(sport=53, dport=51003) / DNS(id=0x2003, qr=1, rcode=2, qd=DNSQR(qname="servfail.example.test")), base_ts + 1.24),
        _eth(IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=51004, dport=53) / DNS(id=0x2004, rd=1, qd=DNSQR(qname="timeout.example.test")), base_ts + 1.3),
    ]
    wrpcap(str(OUT_DIR / "dns-failures.pcap"), dns_pkts)

    # 4. TCP retransmissions & connection resets
    tcp_pkts = [
        _eth(IP(src="192.0.2.10", dst="203.0.113.80") / TCP(sport=60000, dport=80, flags="S", seq=1000), base_ts + 2.0),
        _eth(IP(src="203.0.113.80", dst="192.0.2.10") / TCP(sport=80, dport=60000, flags="SA", seq=2000, ack=1001), base_ts + 2.02),
        _eth(IP(src="192.0.2.10", dst="203.0.113.80") / TCP(sport=60000, dport=80, flags="A", seq=1001, ack=2001), base_ts + 2.03),
        _eth(IP(src="192.0.2.10", dst="203.0.113.80") / TCP(sport=60000, dport=80, flags="PA", seq=1001, ack=2001) / Raw(load=b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"), base_ts + 2.04),
        # Retransmission of same seq
        _eth(IP(src="192.0.2.10", dst="203.0.113.80") / TCP(sport=60000, dport=80, flags="PA", seq=1001, ack=2001) / Raw(load=b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"), base_ts + 2.24),
        # Dup ACKs
        _eth(IP(src="203.0.113.80", dst="192.0.2.10") / TCP(sport=80, dport=60000, flags="A", seq=2001, ack=1031), base_ts + 2.25),
        _eth(IP(src="203.0.113.80", dst="192.0.2.10") / TCP(sport=80, dport=60000, flags="A", seq=2001, ack=1031), base_ts + 2.26),
        # Reset
        _eth(IP(src="203.0.113.80", dst="192.0.2.10") / TCP(sport=80, dport=60000, flags="R", seq=2001, ack=1031), base_ts + 2.30),
    ]
    wrpcap(str(OUT_DIR / "tcp-retrans-rst.pcap"), tcp_pkts)

    # 5. Truncated PCAP file (valid prefix + cut-off trailing bytes)
    valid_path = OUT_DIR / "tcp-retrans-rst.pcap"
    raw_bytes = valid_path.read_bytes()
    (OUT_DIR / "truncated.pcap").write_bytes(raw_bytes[:-18])

    # 6. Large capture (1,500 packets across multiple protocols & hosts)
    large_pkts = []
    for i in range(1500):
        ts = base_ts + 10.0 + i * 0.005
        if i % 5 == 0:
            pkt = IP(src=f"192.0.2.{(i % 20) + 1}", dst="198.51.100.53") / UDP(sport=40000 + (i % 100), dport=53) / DNS(id=i & 0xFFFF, rd=1, qd=DNSQR(qname=f"host{i % 25}.example.test"))
        elif i % 3 == 0:
            pkt = IP(src=f"192.0.2.{(i % 20) + 1}", dst="203.0.113.10") / TCP(sport=50000 + (i % 50), dport=443, flags="PA", seq=1 + i * 10, ack=1) / Raw(load=b"X" * 64)
        else:
            pkt = IP(src="192.0.2.10", dst="203.0.113.20") / ICMP() / Raw(load=b"ping")
        large_pkts.append(_eth(pkt, ts))
    wrpcap(str(OUT_DIR / "large-capture.pcap"), large_pkts)
    print(f"Generated 6 edge-case captures in {OUT_DIR}")


if __name__ == "__main__":
    main()
