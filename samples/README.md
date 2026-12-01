# Sample & Test Captures

All capture files in this directory are **synthetic, sanitized test captures** using
RFC 5737 / RFC 3849 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`) and locally administered MAC addresses (`02:00:00:*`).
They contain no personal, private, or production network traffic.

## Demo Captures

- `netrix-demo.pcap` / `netrix-demo.pcapng`: 18-packet mixed-protocol baseline capture
  (ARP, DNS, TCP, HTTP metadata, ICMP, ICMPv6, UDP, unknown EtherType).
  Regenerate with `python scripts/make_sample_capture.py`.

## Edge-Case & Diagnostic Test Captures (`test_cases/`)

Regenerate with `python scripts/make_edge_case_captures.py`:

- `ipv4-fragmented.pcap`: Fragmented IPv4 UDP datagram split across multiple IP fragments.
- `ipv6-traffic.pcap`: IPv6 ICMPv6 Echo Request/Reply, DNSv6 (`AAAA`), and TCP SYN.
- `dns-failures.pcap`: Matched DNS `NOERROR`, `NXDOMAIN`, `SERVFAIL`, and an unanswered query.
- `tcp-retrans-rst.pcap`: TCP 3-way handshake, payload, retransmission, duplicate ACKs, and `RST`.
- `truncated.pcap`: Intentionally truncated PCAP file for malformed/EOF resilience testing.
- `large-capture.pcap`: 1,500-packet multi-host capture for analytics and scale testing.
