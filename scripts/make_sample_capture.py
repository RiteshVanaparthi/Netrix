"""Generate the small synthetic capture used for demos and smoke tests.

Run from the repository root:
    python scripts/make_sample_capture.py
"""

from __future__ import annotations

from pathlib import Path

from scapy.config import conf
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, wrpcap

conf.verb = 0

CLIENT_MAC = "02:42:ac:11:00:02"
GATEWAY_MAC = "02:42:ac:11:00:01"
CLIENT_IP = "192.168.1.42"
DNS_IP = "1.1.1.1"
SERVER_IP = "93.184.216.34"
BASE_TIME = 1768478400.0  # 2026-01-15 12:00:00 UTC


def eth_ip(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str):
    return Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip)


def build_packets() -> list:
    packets = []
    offset = 0.0

    def add(packet, delta: float) -> None:
        nonlocal offset
        offset += delta
        packet.time = BASE_TIME + offset
        packets.append(packet)

    add(
        Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
        / ARP(
            op=1,
            hwsrc=CLIENT_MAC,
            psrc=CLIENT_IP,
            hwdst="00:00:00:00:00:00",
            pdst="192.168.1.1",
        ),
        0.0,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / ARP(
            op=2,
            hwsrc=GATEWAY_MAC,
            psrc="192.168.1.1",
            hwdst=CLIENT_MAC,
            pdst=CLIENT_IP,
        ),
        0.12,
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP)
        / UDP(sport=53124, dport=53)
        / DNS(id=0x1A2B, qr=0, qd=DNSQR(qname="example.com", qtype="A")),
        0.35,
    )
    add(
        eth_ip(GATEWAY_MAC, CLIENT_MAC, DNS_IP, CLIENT_IP)
        / UDP(sport=53, dport=53124)
        / DNS(
            id=0x1A2B,
            qr=1,
            qd=DNSQR(qname="example.com", qtype="A"),
            an=DNSRR(rrname="example.com", type="A", ttl=300, rdata=SERVER_IP),
        ),
        0.14,
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, SERVER_IP)
        / TCP(sport=49812, dport=80, flags="S", seq=1000, window=64240),
        1.2,
    )
    add(
        eth_ip(GATEWAY_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
        / TCP(sport=80, dport=49812, flags="SA", seq=9000, ack=1001, window=65535),
        0.08,
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, SERVER_IP)
        / TCP(sport=49812, dport=80, flags="A", seq=1001, ack=9001, window=64240),
        0.04,
    )
    request = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: Netrix-Demo/1.0\r\n"
        b"Accept: text/html\r\n"
        b"Connection: close\r\n\r\n"
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, SERVER_IP)
        / TCP(sport=49812, dport=80, flags="PA", seq=1001, ack=9001, window=64240)
        / Raw(request),
        0.10,
    )
    body = b"<html><body><h1>Netrix demo capture</h1></body></html>"
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: NetrixDemo/1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Content-Length: "
        + str(len(body)).encode()
        + b"\r\n"
        b"Connection: close\r\n\r\n"
        + body
    )
    add(
        eth_ip(GATEWAY_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
        / TCP(sport=80, dport=49812, flags="PA", seq=9001, ack=1001 + len(request), window=65535)
        / Raw(response),
        0.42,
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, SERVER_IP)
        / TCP(sport=49812, dport=80, flags="FA", seq=1001 + len(request), ack=9001 + len(response)),
        0.03,
    )
    add(
        eth_ip(GATEWAY_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
        / TCP(sport=80, dport=49812, flags="FA", seq=9001 + len(response), ack=1002 + len(request)),
        0.05,
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP)
        / ICMP(type=8, id=0x42, seq=1)
        / Raw(b"netrix-ping-payload"),
        2.4,
    )
    add(
        eth_ip(GATEWAY_MAC, CLIENT_MAC, DNS_IP, CLIENT_IP)
        / ICMP(type=0, id=0x42, seq=1)
        / Raw(b"netrix-ping-payload"),
        0.021,
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP)
        / UDP(sport=53125, dport=123)
        / Raw(b"\x1b" + b"\x00" * 47),
        4.0,
    )
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC, type=0x86DD)
        / IPv6(src="fe80::1", dst="ff02::1")
        / ICMPv6EchoRequest(id=7, seq=1)
        / Raw(b"v6-netrix"),
        5.0,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC, type=0x86DD)
        / IPv6(src="fe80::2", dst="fe80::1")
        / ICMPv6EchoReply(id=7, seq=1)
        / Raw(b"v6-netrix"),
        0.3,
    )
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC, type=0x88B5) / Raw(b"\x01\x02\x03Netrix unknown frame"),
        8.0,
    )
    add(
        eth_ip(CLIENT_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP)
        / UDP(sport=53126, dport=5353)
        / Raw(b"\x00\x00\x84\x00\x00\x01\x00\x00\x00\x00\x00\x00"),
        7.5,
    )
    return packets


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    samples = root / "samples"
    samples.mkdir(exist_ok=True)
    packets = build_packets()
    pcap_path = samples / "netrix-demo.pcap"
    pcapng_path = samples / "netrix-demo.pcapng"
    wrpcap(str(pcap_path), packets)
    writer = PcapNgWriter(str(pcapng_path))
    for packet in packets:
        writer.write(packet)
    writer.close()
    print(f"Wrote {len(packets)} packets to {pcap_path}")
    print(f"Wrote {len(packets)} packets to {pcapng_path}")


if __name__ == "__main__":
    main()
