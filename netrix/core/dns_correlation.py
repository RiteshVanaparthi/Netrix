"""DNS query/response correlation and DNS intelligence analytics."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from netrix.core.packet_record import PacketRecord

DNS_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DNS_QTYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}


def dns_rcode_name(rcode: int | None) -> str:
    if rcode is None:
        return "—"
    return DNS_RCODE_NAMES.get(rcode, f"RCODE-{rcode}")


def dns_qtype_name(qtype: int | None) -> str:
    if qtype is None:
        return "—"
    return DNS_QTYPE_NAMES.get(qtype, f"TYPE{qtype}")


@dataclass(frozen=True, slots=True)
class DnsExchange:
    """A correlated DNS query/response pair (or an unmatched query/response)."""

    transaction_id: int | None
    query_name: str
    qtype: int | None
    qtype_name: str
    client_ip: str
    server_ip: str
    query_packet: int | None
    response_packet: int | None
    query_timestamp: float | None
    response_timestamp: float | None
    rtt_ms: float | None
    rcode: int | None
    rcode_name: str
    status: str  # "Resolved", "Failed (...)", "Unanswered", "Unsolicited Response"
    answers: tuple[str, ...] = ()

    @property
    def is_failed(self) -> bool:
        return self.rcode is not None and self.rcode != 0

    @property
    def is_unanswered(self) -> bool:
        return self.query_packet is not None and self.response_packet is None


@dataclass(slots=True)
class DnsIntelligenceReport:
    """Aggregated DNS correlation and intelligence summary."""

    exchanges: list[DnsExchange] = field(default_factory=list)
    total_queries: int = 0
    total_responses: int = 0
    matched_count: int = 0
    unanswered_count: int = 0
    failed_count: int = 0
    avg_rtt_ms: float | None = None
    min_rtt_ms: float | None = None
    max_rtt_ms: float | None = None
    top_domains: list[tuple[str, int]] = field(default_factory=list)
    rcode_counts: list[tuple[str, int]] = field(default_factory=list)
    qtype_counts: list[tuple[str, int]] = field(default_factory=list)
    failed_domains: list[tuple[str, int]] = field(default_factory=list)


def _pair_key(record: PacketRecord) -> tuple[str, str]:
    a = record.source_ip or record.source_mac or ""
    b = record.destination_ip or record.destination_mac or ""
    return (a, b) if a <= b else (b, a)


def correlate_dns(records: Sequence[PacketRecord]) -> DnsIntelligenceReport:
    """Match DNS queries with corresponding responses and compute DNS metrics."""
    dns_records = [r for r in records if r.protocol == "DNS"]
    pending: dict[tuple[int | None, tuple[str, str], str], list[PacketRecord]] = {}
    pending_fallback: dict[tuple[int | None, tuple[str, str]], list[PacketRecord]] = {}

    exchanges: list[DnsExchange] = []
    total_queries = 0
    total_responses = 0
    matched_count = 0
    domain_counter: Counter[str] = Counter()
    qtype_counter: Counter[str] = Counter()
    rcode_counter: Counter[str] = Counter()
    failed_domain_counter: Counter[str] = Counter()
    rtts: list[float] = []

    for rec in dns_records:
        is_resp = rec.dns_is_response is True
        qname = (rec.dns_query or "").rstrip(".").casefold()
        pair = _pair_key(rec)

        if not is_resp:
            total_queries += 1
            if qname:
                domain_counter[qname] += 1
            qtype_counter[dns_qtype_name(rec.dns_query_type)] += 1
            pending.setdefault((rec.dns_transaction_id, pair, qname), []).append(rec)
            pending_fallback.setdefault((rec.dns_transaction_id, pair), []).append(rec)
        else:
            total_responses += 1
            rcode_label = dns_rcode_name(rec.dns_rcode)
            rcode_counter[rcode_label] += 1

            query_rec: PacketRecord | None = None
            exact_key = (rec.dns_transaction_id, pair, qname)
            bucket = pending.get(exact_key)
            if bucket:
                query_rec = bucket.pop(0)
                fb_bucket = pending_fallback.get((rec.dns_transaction_id, pair))
                if fb_bucket and query_rec in fb_bucket:
                    fb_bucket.remove(query_rec)
            else:
                fb_bucket = pending_fallback.get((rec.dns_transaction_id, pair))
                if fb_bucket:
                    query_rec = fb_bucket.pop(0)
                    q_qname = (query_rec.dns_query or "").rstrip(".").casefold()
                    q_bucket = pending.get((query_rec.dns_transaction_id, pair, q_qname))
                    if q_bucket and query_rec in q_bucket:
                        q_bucket.remove(query_rec)

            rtt_ms: float | None = None
            if (
                query_rec is not None
                and query_rec.timestamp is not None
                and rec.timestamp is not None
            ):
                delta = (rec.timestamp - query_rec.timestamp) * 1000.0
                if delta >= 0:
                    rtt_ms = round(delta, 3)
                    rtts.append(rtt_ms)

            effective_qname = (
                (query_rec.dns_query if query_rec else None)
                or rec.dns_query
                or "—"
            )
            effective_qtype = (
                query_rec.dns_query_type if query_rec else None
            ) or rec.dns_query_type
            rcode = rec.dns_rcode
            if rcode is None or rcode == 0:
                status = "Resolved" if query_rec is not None else "Unsolicited Response"
            else:
                status = f"Failed ({rcode_label})"
                if effective_qname != "—":
                    failed_domain_counter[effective_qname.rstrip(".").casefold()] += 1

            if query_rec is not None:
                matched_count += 1
                client_ip = query_rec.source_ip or query_rec.source_mac or "—"
                server_ip = query_rec.destination_ip or query_rec.destination_mac or "—"
            else:
                client_ip = rec.destination_ip or rec.destination_mac or "—"
                server_ip = rec.source_ip or rec.source_mac or "—"

            exchanges.append(
                DnsExchange(
                    transaction_id=rec.dns_transaction_id,
                    query_name=effective_qname,
                    qtype=effective_qtype,
                    qtype_name=dns_qtype_name(effective_qtype),
                    client_ip=client_ip,
                    server_ip=server_ip,
                    query_packet=query_rec.number if query_rec else None,
                    response_packet=rec.number,
                    query_timestamp=query_rec.timestamp if query_rec else None,
                    response_timestamp=rec.timestamp,
                    rtt_ms=rtt_ms,
                    rcode=rcode,
                    rcode_name=rcode_label,
                    status=status,
                    answers=rec.dns_answers,
                )
            )

    # Remaining unmatched queries
    unanswered_count = 0
    for bucket in pending_fallback.values():
        for query_rec in bucket:
            unanswered_count += 1
            exchanges.append(
                DnsExchange(
                    transaction_id=query_rec.dns_transaction_id,
                    query_name=query_rec.dns_query or "—",
                    qtype=query_rec.dns_query_type,
                    qtype_name=dns_qtype_name(query_rec.dns_query_type),
                    client_ip=query_rec.source_ip or query_rec.source_mac or "—",
                    server_ip=query_rec.destination_ip or query_rec.destination_mac or "—",
                    query_packet=query_rec.number,
                    response_packet=None,
                    query_timestamp=query_rec.timestamp,
                    response_timestamp=None,
                    rtt_ms=None,
                    rcode=None,
                    rcode_name="—",
                    status="Unanswered",
                    answers=(),
                )
            )

    exchanges.sort(
        key=lambda e: (
            e.query_packet if e.query_packet is not None else (e.response_packet or 0)
        )
    )
    failed_count = sum(1 for e in exchanges if e.is_failed)

    return DnsIntelligenceReport(
        exchanges=exchanges,
        total_queries=total_queries,
        total_responses=total_responses,
        matched_count=matched_count,
        unanswered_count=unanswered_count,
        failed_count=failed_count,
        avg_rtt_ms=round(sum(rtts) / len(rtts), 3) if rtts else None,
        min_rtt_ms=round(min(rtts), 3) if rtts else None,
        max_rtt_ms=round(max(rtts), 3) if rtts else None,
        top_domains=domain_counter.most_common(15),
        rcode_counts=rcode_counter.most_common(),
        qtype_counts=qtype_counter.most_common(),
        failed_domains=failed_domain_counter.most_common(15),
    )
