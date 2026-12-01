"""Privacy-conscious Netrix AI Assistant (local-first + optional opt-in LLM)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass

from netrix.core.analytics import compute_analytics
from netrix.core.anomaly_detector import AnomalyFinding, detect_anomalies
from netrix.core.display_filter import validate_display_filter
from netrix.core.dns_correlation import correlate_dns
from netrix.core.formatting import format_bytes, format_duration
from netrix.core.packet_record import PacketRecord
from netrix.core.tcp_diagnostics import analyze_tcp_performance
from netrix.core.tcp_stream import TcpStream


DEFAULT_OLLAMA_ENDPOINT = "http://localhost:11434/api/generate"
DEFAULT_OPENAI_ENDPOINT = "https://api.openai.com/v1/chat/completions"


@dataclass(frozen=True, slots=True)
class AiProviderConfig:
    """Configuration for optional external/local LLM enrichment."""

    mode: str = "local"  # "local" (offline deterministic), "ollama", "openai_compatible"
    endpoint: str = ""
    model: str = "llama3.2"
    api_key: str = ""
    allow_external: bool = False

    def resolved_endpoint(self) -> str:
        if self.endpoint.strip():
            return self.endpoint.strip()
        if self.mode == "openai_compatible":
            return DEFAULT_OPENAI_ENDPOINT
        return DEFAULT_OLLAMA_ENDPOINT


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_DOMAIN_RE = re.compile(r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+\b")


def redact_sensitive_text(text: str, *, capture_name: str = "") -> str:
    """Pseudonymize IPs, MACs, domains, and capture filenames before LLM calls."""
    if not text:
        return text

    result = text
    if capture_name and capture_name != "Capture":
        result = result.replace(capture_name, "[CAPTURE]")

    mapping: dict[str, str] = {}
    counters: dict[str, int] = {"IP": 0, "MAC": 0, "IPv6": 0, "DOMAIN": 0}

    def _sub(prefix: str, match: re.Match[str]) -> str:
        token = match.group(0)
        key = f"{prefix}:{token.casefold()}"
        if key not in mapping:
            counters[prefix] += 1
            mapping[key] = f"[{prefix}-{counters[prefix]}]"
        return mapping[key]

    result = _MAC_RE.sub(lambda m: _sub("MAC", m), result)
    result = _IPV4_RE.sub(lambda m: _sub("IP", m), result)
    result = _IPV6_RE.sub(lambda m: _sub("IPv6", m), result)
    result = _DOMAIN_RE.sub(lambda m: _sub("DOMAIN", m), result)
    return result


def natural_language_to_filter(query: str) -> tuple[str, str]:
    """Convert a plain-English request into a validated Netrix display filter.

    Returns ``(expression, explanation)``.
    """
    text = query.strip()
    lower = text.casefold()
    clauses: list[str] = []

    # Protocols
    for proto in ("dns", "http", "https", "tcp", "udp", "arp", "icmpv6", "icmp", "dhcp", "ipv6", "ipv4"):
        if re.search(rf"\b{proto}\b", lower):
            clauses.append(proto)
            break

    # Bookmarks
    if "bookmark" in lower or "starred" in lower:
        clauses.append("bookmarked")

    # TCP flags
    if "syn" in lower and "ack" not in lower:
        clauses.append("tcp.flags.syn == true")
    if "reset" in lower or re.search(r"\brst\b", lower):
        clauses.append("tcp.flags.rst == true")
    if re.search(r"\bfin\b", lower):
        clauses.append("tcp.flags.fin == true")

    # DNS failures
    if "fail" in lower and "dns" in lower:
        clauses.append("dns.rcode != 0")
    elif "nxdomain" in lower:
        clauses.append("dns.rcode == 3")

    # HTTP methods / errors
    for method in ("get", "post", "put", "delete", "head"):
        if re.search(rf"\b{method}\b", lower) and "http" in lower:
            clauses.append(f"http.method == {method.upper()}")
            break
    if "http" in lower and ("error" in lower or "4xx" in lower or "5xx" in lower):
        clauses.append("http.status >= 400")

    # Ports
    port_match = re.search(r"(?:port|on)\s+(\d{1,5})\b", lower)
    if port_match:
        port = int(port_match.group(1))
        if 1 <= port <= 65535:
            if "udp" in lower:
                clauses.append(f"udp.port == {port}")
            else:
                clauses.append(f"tcp.port == {port}")

    # IP addresses
    ip_matches = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", text)
    for ip_str in ip_matches:
        if f"from {ip_str.casefold()}" in lower or f"src {ip_str.casefold()}" in lower:
            clauses.append(f"ip.src == {ip_str}")
        elif f"to {ip_str.casefold()}" in lower or f"dst {ip_str.casefold()}" in lower:
            clauses.append(f"ip.dst == {ip_str}")
        else:
            clauses.append(f"ip.addr == {ip_str}")

    # Length comparisons
    gt_len = re.search(r"(?:larger|bigger|greater|more)\s+than\s+(\d+)", lower)
    if gt_len:
        clauses.append(f"frame.len > {gt_len.group(1)}")
    lt_len = re.search(r"(?:smaller|less)\s+than\s+(\d+)", lower)
    if lt_len:
        clauses.append(f"frame.len < {lt_len.group(1)}")

    # Domain substring
    dom_match = re.search(r"(?:domain|host|for)\s+([a-z0-9.-]+\.[a-z]{2,})", lower)
    if dom_match:
        domain = dom_match.group(1)
        if "http" in lower:
            clauses.append(f"http.host contains {domain}")
        else:
            clauses.append(f"dns.qname contains {domain}")

    # Deduplicate preserving order
    unique: list[str] = []
    for c in clauses:
        if c not in unique:
            unique.append(c)

    if not unique:
        # Fallback to info substring search
        safe = text.replace('"', "")
        expr = f'info contains "{safe}"' if safe else ""
        return expr, "Converted to a safe packet summary search."

    expr = " and ".join(unique)
    err = validate_display_filter(expr)
    if err:
        return "", f"Could not build a valid filter ({err})."
    return expr, f"Generated display filter: `{expr}`"


def explain_tcp_stream(stream: TcpStream) -> str:
    """Explain what happened in a TCP stream and why it reset (if applicable)."""
    if not stream.segments:
        return "This TCP stream contains no segments."

    has_syn = any("SYN" in s.flags and "ACK" not in s.flags for s in stream.segments)
    has_syn_ack = any("SYN" in s.flags and "ACK" in s.flags for s in stream.segments)
    rst_segs = [s for s in stream.segments if "RST" in s.flags]
    fin_segs = [s for s in stream.segments if "FIN" in s.flags]

    lines = [
        f"### TCP Stream Explanation: {stream.client_endpoint} \u2194 {stream.server_endpoint}",
        f"- **Packets:** {stream.total_packets} | **Application payload:** "
        f"{format_bytes(stream.total_bytes)} (Client\u2192Server: {format_bytes(stream.client_bytes)}, "
        f"Server\u2192Client: {format_bytes(stream.server_bytes)})",
    ]
    if has_syn and has_syn_ack:
        lines.append("- **Handshake:** Standard TCP 3-way handshake observed.")
    elif has_syn and not has_syn_ack:
        lines.append("- **Handshake:** SYN was sent, but no SYN-ACK response was captured (connection may have been refused, dropped, or filtered).")
    else:
        lines.append("- **Handshake:** Capture began mid-connection (no initial SYN seen).")

    if stream.retransmission_count or stream.out_of_order_count:
        lines.append(
            f"- **Transport health:** {stream.retransmission_count} retransmission(s), "
            f"{stream.out_of_order_count} out-of-order segment(s)."
        )

    if rst_segs:
        first_rst = rst_segs[0]
        who = "client" if first_rst.direction == "C->S" else "server"
        lines.append(
            f"- **Why did it reset?** Packet #{first_rst.packet_number} ({first_rst.source}) "
            f"sent a **TCP RST** from the {who}. "
            + (
                "Because no SYN-ACK preceded it, the target port was likely closed or blocked."
                if has_syn and not has_syn_ack
                else "This indicates an abrupt connection teardown (application abort, idle timeout, or middlebox reset)."
            )
        )
    elif fin_segs:
        lines.append("- **Teardown:** Graceful FIN teardown observed.")
    else:
        lines.append("- **Teardown:** No FIN or RST observed before the capture ended.")

    return "\n".join(lines)


def summarize_dns_activity(records: Sequence[PacketRecord]) -> str:
    """Generate a concise human-readable summary of DNS activity."""
    report = correlate_dns(records)
    if report.total_queries == 0 and report.total_responses == 0:
        return "No DNS packets were found in the current view."

    lines = [
        "### DNS Activity Summary",
        f"- **Queries:** {report.total_queries} | **Responses:** {report.total_responses} | "
        f"**Matched:** {report.matched_count} | **Unanswered:** {report.unanswered_count} | "
        f"**Failed:** {report.failed_count}",
    ]
    if report.avg_rtt_ms is not None:
        lines.append(
            f"- **Response latency (RTT):** avg {report.avg_rtt_ms:.2f} ms "
            f"(min {report.min_rtt_ms:.2f} ms, max {report.max_rtt_ms:.2f} ms)"
        )
    if report.top_domains:
        top = ", ".join(f"{d} ({c})" for d, c in report.top_domains[:5])
        lines.append(f"- **Top queried domains:** {top}")
    if report.failed_domains:
        failed = ", ".join(f"{d} ({c})" for d, c in report.failed_domains[:5])
        lines.append(f"- **Domains with lookup failures:** {failed}")
    return "\n".join(lines)


def explain_anomaly(finding: AnomalyFinding) -> str:
    """Provide a clear, evidence-backed explanation of an AnomalyFinding."""
    lines = [
        f"### Anomaly Explanation: {finding.title}",
        f"- **Severity:** {finding.severity} | **Category:** {finding.category}",
        f"- **What was observed:** {finding.observation}",
        "- **Packet evidence:**",
    ]
    for k, v in finding.evidence:
        lines.append(f"  - {k}: {v}")
    lines.append(f"- **Why this matters:** {finding.interpretation}")
    return "\n".join(lines)


def summarize_capture(
    records: Sequence[PacketRecord],
    *,
    capture_name: str = "Capture",
) -> str:
    """Generate a privacy-safe, offline investigation summary of the capture."""
    if not records:
        return "No packets are currently visible to summarize."

    analytics = compute_analytics(records)
    tcp_diag = analyze_tcp_performance(records)
    anomalies = detect_anomalies(records)

    top_protos = ", ".join(
        f"{p.protocol} ({p.packets})" for p in analytics.protocol_stats[:5]
    )
    top_hosts = ", ".join(
        f"{h.host} ({format_bytes(h.total_bytes)})" for h in analytics.top_talkers[:4]
    )

    lines = [
        f"### Capture Summary — {capture_name}",
        f"- **Packets:** {analytics.packet_count} | **Volume:** {format_bytes(analytics.total_bytes)} | "
        f"**Span:** {format_duration(analytics.duration)}",
        f"- **Top protocols:** {top_protos or 'N/A'}",
        f"- **Top talkers:** {top_hosts or 'N/A'}",
        f"- **TCP health:** {tcp_diag.stream_count} streams, "
        f"{tcp_diag.retransmissions} retransmissions, {tcp_diag.resets} resets",
        f"- **Anomaly indicators:** {len(anomalies.findings)} detected",
    ]
    if anomalies.findings:
        for f in anomalies.findings[:5]:
            lines.append(f"  - [{f.severity}] {f.title}: {f.observation}")
    return "\n".join(lines)


def answer_question(
    question: str,
    records: Sequence[PacketRecord],
    *,
    capture_name: str = "Capture",
    selected_stream: TcpStream | None = None,
    provider: AiProviderConfig | None = None,
) -> str:
    """Answer a user's investigation question locally, with optional opt-in LLM polish."""
    q = question.strip()
    lower = q.casefold()

    # Deterministic local routing
    if lower.startswith("filter:") or "filter for" in lower or "show me " in lower:
        _, explanation = natural_language_to_filter(q)
        local_answer = explanation
    elif ("tcp" in lower or "reset" in lower or "connection" in lower) and selected_stream is not None:
        local_answer = explain_tcp_stream(selected_stream)
    elif "dns" in lower:
        local_answer = summarize_dns_activity(records)
    elif "anomal" in lower or "suspicious" in lower or "report" in lower or "scan" in lower:
        local_answer = detect_anomalies(records).to_markdown(capture_name)
    else:
        local_answer = summarize_capture(records, capture_name=capture_name)

    if provider is None or provider.mode == "local":
        return local_answer

    if provider.mode == "openai_compatible" and not provider.allow_external:
        return (
            local_answer
            + "\n\n> Privacy guard: External AI provider is disabled. Enable explicit opt-in to send redacted summaries."
        )

    # Optional LLM enrichment using ONLY the redacted summary and redacted question
    redacted_summary = redact_sensitive_text(local_answer, capture_name=capture_name)
    redacted_question = redact_sensitive_text(q, capture_name=capture_name)
    endpoint = provider.resolved_endpoint()
    try:
        prompt = (
            "You are a concise network analysis assistant. Based strictly on the following "
            "redacted packet metadata summary (do not invent facts), answer the user's question.\n\n"
            f"Summary:\n{redacted_summary}\n\nQuestion: {redacted_question}"
        )
        if provider.mode == "ollama":
            body = json.dumps(
                {"model": provider.model, "prompt": prompt, "stream": False}
            ).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                text = str(data.get("response", "")).strip()
                if text:
                    return text
        elif provider.mode == "openai_compatible":
            body = json.dumps(
                {
                    "model": provider.model,
                    "messages": [{"role": "user", "content": prompt}],
                }
            ).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            if provider.api_key:
                headers["Authorization"] = f"Bearer {provider.api_key}"
            req = urllib.request.Request(
                endpoint,
                data=body,
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                choices = data.get("choices") or []
                if choices:
                    text = str(choices[0].get("message", {}).get("content", "")).strip()
                    if text:
                        return text
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        pass

    return local_answer
