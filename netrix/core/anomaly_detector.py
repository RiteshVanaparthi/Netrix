"""Explainable rule- and statistics-based network anomaly detection engine."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field

from netrix.core.analytics import compute_analytics
from netrix.core.dns_correlation import correlate_dns
from netrix.core.packet_record import PacketRecord
from netrix.core.tcp_diagnostics import analyze_tcp_performance


@dataclass(frozen=True, slots=True)
class AnomalyFinding:
    """An explainable anomaly indicator backed by packet evidence."""

    category: str
    severity: str  # "High", "Medium", "Low"
    title: str
    observation: str
    evidence: tuple[tuple[str, str], ...]
    interpretation: str
    packet_numbers: tuple[int, ...] = ()

    def to_markdown(self) -> str:
        lines = [
            f"### [{self.severity}] {self.title}",
            f"- **Category:** {self.category} (Indicator — not a confirmed attack)",
            f"- **Observation:** {self.observation}",
            "- **Evidence:**",
        ]
        for key, value in self.evidence:
            lines.append(f"  - {key}: {value}")
        lines.append(f"- **Possible interpretation:** {self.interpretation}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "observation": self.observation,
            "evidence": {k: v for k, v in self.evidence},
            "interpretation": self.interpretation,
            "packet_numbers": list(self.packet_numbers[:200]),
        }


@dataclass(slots=True)
class AnomalyReport:
    """Full investigation report produced by the anomaly detection engine."""

    total_packets_analyzed: int
    findings: list[AnomalyFinding] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "High")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "Medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "Low")

    def to_markdown(self, capture_name: str = "Capture") -> str:
        lines = [
            f"# Network Analysis Investigation Report — {capture_name}",
            "",
            f"- **Packets analyzed:** {self.total_packets_analyzed}",
            f"- **Indicators detected:** {len(self.findings)} "
            f"(High: {self.high_count}, Medium: {self.medium_count}, Low: {self.low_count})",
            "",
            "> Note: Findings below are statistical and rule-based **indicators** based on "
            "observed packet evidence, not confirmed attacks.",
            "",
        ]
        if not self.findings:
            lines.append("No anomalous traffic indicators were triggered under current thresholds.")
        else:
            for finding in self.findings:
                lines.append(finding.to_markdown())
                lines.append("")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "total_packets_analyzed": self.total_packets_analyzed,
            "indicator_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _time_window_label(records: Sequence[PacketRecord]) -> str:
    ts = [r.timestamp for r in records if r.timestamp is not None]
    if len(ts) < 2:
        return "N/A"
    span = max(ts) - min(ts)
    return f"{span:.2f} seconds"


def detect_anomalies(
    records: Sequence[PacketRecord],
    *,
    port_scan_threshold: int = 10,
    syn_flood_threshold: int = 20,
    dns_failure_threshold: int = 5,
    periodic_min_packets: int = 5,
) -> AnomalyReport:
    """Run explainable anomaly detection rules over ``records``."""
    report = AnomalyReport(total_packets_analyzed=len(records))
    if not records:
        return report

    # 1. Port scanning indicators: one source contacting many destination ports on a host
    src_dst_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    src_dst_records: dict[tuple[str, str], list[PacketRecord]] = defaultdict(list)
    for rec in records:
        if rec.source_ip and rec.destination_ip and rec.destination_port is not None:
            key = (rec.source_ip, rec.destination_ip)
            src_dst_ports[key].add(rec.destination_port)
            src_dst_records[key].append(rec)

    for (src, dst), ports in sorted(
        src_dst_ports.items(), key=lambda kv: -len(kv[1])
    ):
        if len(ports) >= port_scan_threshold:
            recs = src_dst_records[(src, dst)]
            syn_count = sum(1 for r in recs if r.tcp_syn and not r.tcp_ack_flag)
            severity = "High" if len(ports) >= 25 else "Medium"
            report.findings.append(
                AnomalyFinding(
                    category="Port Scan",
                    severity=severity,
                    title="Unusual multi-port connection pattern indicator",
                    observation=(
                        f"Source {src} contacted {len(ports)} distinct destination ports "
                        f"on {dst} across {len(recs)} packets."
                    ),
                    evidence=(
                        ("Source", src),
                        ("Destination", dst),
                        ("Distinct destination ports", str(len(ports))),
                        ("Total packets", str(len(recs))),
                        ("TCP SYN packets", str(syn_count)),
                        ("Time window", _time_window_label(recs)),
                    ),
                    interpretation=(
                        "This pattern may be consistent with port scanning or service "
                        "discovery activity. Further investigation is required."
                    ),
                    packet_numbers=tuple(r.number for r in recs),
                )
            )

    # 2. SYN flood indicators: high SYN without corresponding SYN-ACK/ACK completion
    syn_by_target: dict[str, list[PacketRecord]] = defaultdict(list)
    synack_by_target: Counter[str] = Counter()
    for rec in records:
        if rec.transport == "TCP" and rec.destination_ip and rec.source_ip:
            if rec.tcp_syn and not rec.tcp_ack_flag:
                syn_by_target[rec.destination_ip].append(rec)
            elif rec.tcp_syn and rec.tcp_ack_flag:
                synack_by_target[rec.source_ip] += 1

    for target, syn_recs in sorted(syn_by_target.items(), key=lambda kv: -len(kv[1])):
        if len(syn_recs) >= syn_flood_threshold:
            completed = synack_by_target.get(target, 0)
            ratio = completed / len(syn_recs)
            if ratio < 0.25:
                unique_sources = len({r.source_ip for r in syn_recs if r.source_ip})
                report.findings.append(
                    AnomalyFinding(
                        category="SYN Flood",
                        severity="High",
                        title="Elevated unanswered TCP SYN traffic indicator",
                        observation=(
                            f"Host {target} received {len(syn_recs)} TCP SYN packets "
                            f"with only {completed} SYN-ACK responses."
                        ),
                        evidence=(
                            ("Target host", target),
                            ("Unique source IPs", str(unique_sources)),
                            ("SYN packets", str(len(syn_recs))),
                            ("SYN-ACK responses", str(completed)),
                            ("Completion ratio", f"{ratio:.1%}"),
                            ("Time window", _time_window_label(syn_recs)),
                        ),
                        interpretation=(
                            "This pattern may indicate half-open connection exhaustion "
                            "(SYN flood) or an unreachable/firewalled service. Further "
                            "investigation is required."
                        ),
                        packet_numbers=tuple(r.number for r in syn_recs),
                    )
                )

    # 3. DNS anomalies: high failed lookup rate or query burst
    dns_report = correlate_dns(records)
    if dns_report.total_queries >= 10:
        failed_exchanges = [e for e in dns_report.exchanges if e.is_failed]
        if len(failed_exchanges) >= dns_failure_threshold:
            fail_rate = len(failed_exchanges) / max(1, dns_report.total_queries)
            if fail_rate >= 0.30:
                pkt_nums = tuple(
                    p
                    for e in failed_exchanges
                    for p in (e.query_packet, e.response_packet)
                    if p is not None
                )
                top_fail = ", ".join(f"{d} ({c})" for d, c in dns_report.failed_domains[:3]) or "N/A"
                report.findings.append(
                    AnomalyFinding(
                        category="DNS Anomaly",
                        severity="Medium",
                        title="High rate of failed DNS lookups indicator",
                        observation=(
                            f"{len(failed_exchanges)} of {dns_report.total_queries} DNS queries "
                            f"({fail_rate:.1%}) returned error response codes."
                        ),
                        evidence=(
                            ("Total DNS queries", str(dns_report.total_queries)),
                            ("Failed lookups", str(len(failed_exchanges))),
                            ("Failure rate", f"{fail_rate:.1%}"),
                            ("Top failed domains", top_fail),
                        ),
                        interpretation=(
                            "Elevated NXDOMAIN/SERVFAIL responses can indicate misconfigured "
                            "services, stale DNS records, or domain-generation activity. "
                            "Further investigation is required."
                        ),
                        packet_numbers=pkt_nums,
                    )
                )

    # 4. Traffic spikes: time buckets significantly above mean + 2.5 * std
    analytics = compute_analytics(records)
    if len(analytics.time_buckets) >= 5:
        counts = [b.packets for b in analytics.time_buckets]
        mean = sum(counts) / len(counts)
        variance = sum((c - mean) ** 2 for c in counts) / len(counts)
        std = math.sqrt(variance)
        threshold = mean + 2.5 * std
        if std > 0:
            spike_buckets = [b for b in analytics.time_buckets if b.packets > threshold and b.packets >= 10]
            if spike_buckets:
                peak = max(spike_buckets, key=lambda b: b.packets)
                spike_pkts = tuple(
                    r.number
                    for r in records
                    if r.timestamp is not None and peak.start <= r.timestamp <= peak.end
                )
                report.findings.append(
                    AnomalyFinding(
                        category="Traffic Spike",
                        severity="Medium",
                        title="Sudden traffic volume spike indicator",
                        observation=(
                            f"Peak interval recorded {peak.packets} packets "
                            f"(capture mean {mean:.1f} packets/interval, threshold {threshold:.1f})."
                        ),
                        evidence=(
                            ("Peak packets in interval", str(peak.packets)),
                            ("Peak bytes in interval", str(peak.bytes)),
                            ("Average packets/interval", f"{mean:.1f}"),
                            ("Spike intervals detected", str(len(spike_buckets))),
                        ),
                        interpretation=(
                            "Traffic bursts may reflect legitimate bulk transfers, scheduled "
                            "jobs, or abnormal flooding. Further investigation is required."
                        ),
                        packet_numbers=spike_pkts,
                    )
                )

    # 5. TCP anomalies: excessive retransmissions or resets
    tcp_report = analyze_tcp_performance(records)
    if tcp_report.total_tcp_packets >= 10:
        retrans_rate = tcp_report.retransmissions / tcp_report.total_tcp_packets
        if tcp_report.retransmissions >= 5 and retrans_rate >= 0.10:
            retrans_pkts = tuple(
                i.packet_number
                for i in tcp_report.issues
                if i.issue_type == "Retransmission"
            )
            report.findings.append(
                AnomalyFinding(
                    category="TCP Anomaly",
                    severity="Medium",
                    title="Elevated TCP retransmission rate indicator",
                    observation=(
                        f"Detected {tcp_report.retransmissions} TCP retransmissions out of "
                        f"{tcp_report.total_tcp_packets} TCP packets ({retrans_rate:.1%})."
                    ),
                    evidence=(
                        ("TCP packets", str(tcp_report.total_tcp_packets)),
                        ("Retransmissions", str(tcp_report.retransmissions)),
                        ("Duplicate ACKs", str(tcp_report.duplicate_acks)),
                        ("Resets (RST)", str(tcp_report.resets)),
                    ),
                    interpretation=(
                        "High retransmission rates typically indicate packet loss, "
                        "congestion, or asymmetric routing. Further investigation is required."
                    ),
                    packet_numbers=retrans_pkts,
                )
            )
        if tcp_report.resets >= 10 and (tcp_report.resets / tcp_report.total_tcp_packets) >= 0.15:
            rst_pkts = tuple(
                i.packet_number for i in tcp_report.issues if i.issue_type == "Reset"
            )
            report.findings.append(
                AnomalyFinding(
                    category="TCP Anomaly",
                    severity="Medium",
                    title="Frequent TCP connection resets indicator",
                    observation=(
                        f"Observed {tcp_report.resets} TCP RST packets across "
                        f"{tcp_report.stream_count} streams."
                    ),
                    evidence=(
                        ("TCP RST packets", str(tcp_report.resets)),
                        ("Total TCP streams", str(tcp_report.stream_count)),
                    ),
                    interpretation=(
                        "Frequent resets can indicate refused connections, firewall "
                        "terminations, or aggressive scanning. Further investigation is required."
                    ),
                    packet_numbers=rst_pkts,
                )
            )

    # 6. Periodic communication (beaconing indicator)
    pair_records: dict[tuple[str, str, int | None], list[PacketRecord]] = defaultdict(list)
    for rec in records:
        if rec.timestamp is not None and rec.source_ip and rec.destination_ip:
            pair_records[(rec.source_ip, rec.destination_ip, rec.destination_port)].append(rec)

    for (src, dst, dport), recs in pair_records.items():
        if len(recs) < periodic_min_packets:
            continue
        recs_sorted = sorted(recs, key=lambda r: r.timestamp or 0.0)
        intervals = [
            (recs_sorted[i].timestamp or 0.0) - (recs_sorted[i - 1].timestamp or 0.0)
            for i in range(1, len(recs_sorted))
        ]
        intervals = [iv for iv in intervals if iv >= 0.5]
        if len(intervals) < periodic_min_packets - 1:
            continue
        mean_iv = sum(intervals) / len(intervals)
        if mean_iv <= 0:
            continue
        std_iv = math.sqrt(sum((iv - mean_iv) ** 2 for iv in intervals) / len(intervals))
        cv = std_iv / mean_iv
        if cv <= 0.15:
            port_str = str(dport) if dport is not None else "N/A"
            report.findings.append(
                AnomalyFinding(
                    category="Periodic Communication",
                    severity="Low",
                    title="Regular periodic communication interval indicator",
                    observation=(
                        f"{src} communicated with {dst} (port {port_str}) "
                        f"{len(recs_sorted)} times at regular ~{mean_iv:.2f}s intervals."
                    ),
                    evidence=(
                        ("Source", src),
                        ("Destination", dst),
                        ("Destination port", port_str),
                        ("Packet count", str(len(recs_sorted))),
                        ("Mean interval", f"{mean_iv:.2f} s"),
                        ("Interval jitter (CV)", f"{cv:.3f}"),
                    ),
                    interpretation=(
                        "Regular periodic traffic may represent health checks, NTP/telemetry "
                        "heartbeats, or automated polling/beaconing. Further investigation is required."
                    ),
                    packet_numbers=tuple(r.number for r in recs_sorted),
                )
            )

    severity_rank = {"High": 0, "Medium": 1, "Low": 2}
    report.findings.sort(key=lambda f: (severity_rank.get(f.severity, 3), f.category, f.title))
    return report
