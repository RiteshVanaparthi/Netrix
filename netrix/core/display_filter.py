"""Advanced display-filter expressions.

The expression language is intentionally small and explainable. It supports
comparisons against packet metadata, boolean operators, CIDR membership and
simple list membership. It is not a BPF compiler and never evaluates arbitrary
code.

Examples::

    tcp.port == 443
    ip.src == 192.168.1.10 and tcp.flags.syn == true
    dns.qname contains example.com
    ip.addr in (10.0.0.0/8, 192.168.0.0/16)
    not arp and frame.len > 100

Field values come only from the loaded :class:`PacketRecord`; malformed
expressions raise :class:`DisplayFilterError` with a position.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from netrix.core.packet_record import PacketRecord
from netrix.core.protocol_classifier import tcp_flags_names

Predicate = Callable[[PacketRecord, bool], bool]

PROTOCOL_SHORTHANDS: dict[str, str] = {
    "tcp": "TCP",
    "udp": "UDP",
    "dns": "DNS",
    "http": "HTTP",
    "https": "TCP",
    "arp": "ARP",
    "icmp": "ICMP",
    "icmpv6": "ICMPv6",
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "dhcp": "DHCP",
}

# Fields are deliberately explicit. Unknown fields are rejected instead of
# silently matching nothing, so typos cannot hide traffic.
FIELD_ALIASES: dict[str, str] = {
    "frame.number": "frame.number",
    "frame.len": "frame.length",
    "frame.length": "frame.length",
    "frame.protocol": "protocol",
    "protocol": "protocol",
    "ip.src": "ip.src",
    "ip.dst": "ip.dst",
    "ip.addr": "ip.addr",
    "ipv6.src": "ip.src",
    "ipv6.dst": "ip.dst",
    "ipv6.addr": "ip.addr",
    "eth.src": "eth.src",
    "eth.dst": "eth.dst",
    "eth.addr": "eth.addr",
    "tcp.srcport": "tcp.srcport",
    "tcp.dstport": "tcp.dstport",
    "tcp.port": "tcp.port",
    "udp.srcport": "udp.srcport",
    "udp.dstport": "udp.dstport",
    "udp.port": "udp.port",
    "tcp.seq": "tcp.seq",
    "tcp.ack": "tcp.ack",
    "tcp.window": "tcp.window",
    "tcp.len": "tcp.len",
    "tcp.flags": "tcp.flags",
    "tcp.flags.syn": "tcp.flags.syn",
    "tcp.flags.ack": "tcp.flags.ack",
    "tcp.flags.fin": "tcp.flags.fin",
    "tcp.flags.rst": "tcp.flags.rst",
    "tcp.flags.psh": "tcp.flags.psh",
    "tcp.flags.urg": "tcp.flags.urg",
    "dns.qname": "dns.qname",
    "dns.query": "dns.qname",
    "dns.qtype": "dns.qtype",
    "dns.rcode": "dns.rcode",
    "dns.response": "dns.response",
    "dns.id": "dns.id",
    "dns.answer": "dns.answer",
    "http.host": "http.host",
    "http.method": "http.method",
    "http.uri": "http.uri",
    "http.status": "http.status",
    "arp.op": "arp.op",
    "vlan.id": "vlan.id",
    "dhcp.type": "dhcp.type",
    "dhcp.hostname": "dhcp.hostname",
    "info": "info",
    "bookmark": "bookmark",
    "bookmarked": "bookmark",
}

_IP_FIELDS = frozenset({"ip.src", "ip.dst", "ip.addr"})
_NUMERIC_FIELDS = frozenset(
    {
        "frame.number",
        "frame.length",
        "tcp.srcport",
        "tcp.dstport",
        "tcp.port",
        "udp.srcport",
        "udp.dstport",
        "udp.port",
        "tcp.seq",
        "tcp.ack",
        "tcp.window",
        "tcp.len",
        "tcp.flags",
        "dns.qtype",
        "dns.rcode",
        "dns.id",
        "http.status",
        "arp.op",
        "vlan.id",
    }
)
_BOOLEAN_FIELDS = frozenset(
    {
        "dns.response",
        "bookmark",
        "tcp.flags.syn",
        "tcp.flags.ack",
        "tcp.flags.fin",
        "tcp.flags.rst",
        "tcp.flags.psh",
        "tcp.flags.urg",
    }
)
_LIST_FIELDS = frozenset({"dns.answer"})


class DisplayFilterError(ValueError):
    """Raised when a display-filter expression cannot be compiled."""

    def __init__(self, message: str, position: int | None = None) -> None:
        self.position = position
        if position is not None:
            message = f"{message} (position {position + 1})"
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str
    text: str
    position: int


_WORD_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:/%+-")
_KEYWORDS = {
    "and": "AND",
    "or": "OR",
    "not": "NOT",
    "in": "IN",
    "contains": "CONTAINS",
    "matches": "MATCHES",
}
_NUMBER_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|0[xX][0-9a-fA-F]+)$")


def _tokenize(expression: str) -> list[_Token]:
    tokens: list[_Token] = []
    index = 0
    length = len(expression)
    while index < length:
        char = expression[index]
        if char.isspace():
            index += 1
            continue
        if char in "()":
            tokens.append(_Token("LPAREN" if char == "(" else "RPAREN", char, index))
            index += 1
            continue
        if char == ",":
            tokens.append(_Token("COMMA", char, index))
            index += 1
            continue
        if char == "}":
            tokens.append(_Token("RBRACE", char, index))
            index += 1
            continue
        if char == "{":
            tokens.append(_Token("LBRACE", char, index))
            index += 1
            continue
        two = expression[index : index + 2]
        if two in {"==", "!=", ">=", "<=", "&&", "||", "~="}:
            kind = {
                "==": "EQ",
                "!=": "NE",
                ">=": "GE",
                "<=": "LE",
                "&&": "AND",
                "||": "OR",
                "~=": "CONTAINS",
            }[two]
            tokens.append(_Token(kind, two, index))
            index += 2
            continue
        if char in "<>":
            tokens.append(_Token("GT" if char == ">" else "LT", char, index))
            index += 1
            continue
        if char == "!":
            tokens.append(_Token("NOT", char, index))
            index += 1
            continue
        if char == "=":
            tokens.append(_Token("EQ", char, index))
            index += 1
            continue
        if char in {'"', "'"}:
            quote = char
            start = index
            index += 1
            value: list[str] = []
            while index < length:
                current = expression[index]
                if current == "\\" and index + 1 < length:
                    escaped = expression[index + 1]
                    value.append(
                        {"n": "\n", "t": "\t", "r": "\r"}.get(escaped, escaped)
                    )
                    index += 2
                    continue
                if current == quote:
                    index += 1
                    break
                value.append(current)
                index += 1
            else:
                raise DisplayFilterError("Unterminated quoted string", start)
            tokens.append(_Token("STRING", "".join(value), start))
            continue
        if char in _WORD_CHARS:
            start = index
            while index < length and expression[index] in _WORD_CHARS:
                index += 1
            word = expression[start:index]
            lowered = word.casefold()
            kind = _KEYWORDS.get(lowered, "WORD")
            tokens.append(_Token(kind, word, start))
            continue
        raise DisplayFilterError(f"Unexpected character {char!r}", index)
    tokens.append(_Token("EOF", "", length))
    return tokens


@dataclass(frozen=True, slots=True)
class _Literal:
    text: str
    number: float | int | None = None
    is_number: bool = False


class _Parser:
    def __init__(self, expression: str) -> None:
        self.expression = expression
        self.tokens = _tokenize(expression)
        self.position = 0

    @property
    def current(self) -> _Token:
        return self.tokens[self.position]

    def advance(self) -> _Token:
        token = self.current
        if token.kind != "EOF":
            self.position += 1
        return token

    def match(self, *kinds: str) -> _Token | None:
        if self.current.kind in kinds:
            return self.advance()
        return None

    def expect(self, kind: str, message: str) -> _Token:
        if self.current.kind != kind:
            raise DisplayFilterError(message, self.current.position)
        return self.advance()

    def parse(self) -> Predicate:
        if self.current.kind == "EOF":
            return lambda record, bookmarked: True
        predicate = self.parse_or()
        if self.current.kind != "EOF":
            raise DisplayFilterError(
                f"Unexpected token {self.current.text!r}", self.current.position
            )
        return predicate

    def parse_or(self) -> Predicate:
        node = self.parse_and()
        while self.match("OR"):
            right = self.parse_and()
            left = node
            node = lambda record, bookmarked, left=left, right=right: left(
                record, bookmarked
            ) or right(record, bookmarked)
        return node

    def parse_and(self) -> Predicate:
        node = self.parse_unary()
        while self.match("AND"):
            right = self.parse_unary()
            left = node
            node = lambda record, bookmarked, left=left, right=right: left(
                record, bookmarked
            ) and right(record, bookmarked)
        return node

    def parse_unary(self) -> Predicate:
        if self.match("NOT"):
            child = self.parse_unary()
            return lambda record, bookmarked, child=child: not child(record, bookmarked)
        if self.match("LPAREN"):
            node = self.parse_or()
            self.expect("RPAREN", "Expected ')' to close the group")
            return node
        return self.parse_primary()

    def parse_primary(self) -> Predicate:
        token = self.current
        if token.kind not in {"WORD", "STRING"}:
            raise DisplayFilterError("Expected a field name", token.position)
        self.advance()
        field_name = token.text.casefold()
        if token.kind == "STRING":
            raise DisplayFilterError("A field name cannot be quoted", token.position)
        if field_name in PROTOCOL_SHORTHANDS and self.current.kind not in {
            "EQ",
            "NE",
            "GE",
            "LE",
            "GT",
            "LT",
            "CONTAINS",
            "MATCHES",
            "IN",
        }:
            protocol = PROTOCOL_SHORTHANDS[field_name]
            return _compare_node("protocol", "EQ", _Literal(protocol))
        if field_name == "bookmarked" and self.current.kind not in {
            "EQ",
            "NE",
            "GE",
            "LE",
            "GT",
            "LT",
            "CONTAINS",
            "MATCHES",
            "IN",
        }:
            return _compare_node("bookmark", "EQ", _Literal("true"))
        if field_name not in FIELD_ALIASES:
            raise DisplayFilterError(f"Unknown field {token.text!r}", token.position)
        field = FIELD_ALIASES[field_name]
        if self.match("IN"):
            values = self.parse_value_list()
            return _in_node(field, values)
        operator_token = self.match("EQ", "NE", "GE", "LE", "GT", "LT", "CONTAINS", "MATCHES")
        if operator_token is None:
            raise DisplayFilterError(
                f"Expected an operator after {token.text!r}", self.current.position
            )
        operator = {
            "EQ": "EQ",
            "NE": "NE",
            "GE": "GE",
            "LE": "LE",
            "GT": "GT",
            "LT": "LT",
            "CONTAINS": "CONTAINS",
            "MATCHES": "MATCHES",
        }[operator_token.kind]
        literal = self.parse_literal(operator)
        return _compare_node(field, operator, literal)

    def parse_value_list(self) -> list[_Literal]:
        opener = self.current.kind
        if opener not in {"LPAREN", "LBRACE"}:
            raise DisplayFilterError(
                "Expected '(' or '{' after 'in'", self.current.position
            )
        self.advance()
        closer = "RPAREN" if opener == "LPAREN" else "RBRACE"
        values: list[_Literal] = []
        if self.current.kind == closer:
            self.advance()
            return values
        while True:
            values.append(self.parse_literal("EQ"))
            if self.match("COMMA"):
                if self.current.kind == closer:
                    break
                continue
            break
        self.expect(closer, "Expected ',' or the closing bracket")
        return values

    def parse_literal(self, operator: str) -> _Literal:
        token = self.current
        if token.kind in {"STRING", "WORD"}:
            self.advance()
            text = token.text
            if token.kind == "WORD" and _NUMBER_RE.match(text):
                if text.lower().startswith(("0x", "+0x", "-0x")):
                    try:
                        return _Literal(text, int(text, 16), True)
                    except ValueError:
                        pass
                try:
                    number: float | int
                    number = int(text) if re.fullmatch(r"[+-]?\d+", text) else float(text)
                    return _Literal(text, number, True)
                except ValueError:
                    pass
            return _Literal(text)
        if token.kind in {"LPAREN", "LBRACE"} and operator == "EQ":
            raise DisplayFilterError("Expected a value", token.position)
        raise DisplayFilterError("Expected a comparison value", token.position)


def _field_values(record: PacketRecord, field: str, bookmarked: bool) -> list[object]:
    if field == "frame.number":
        return [record.number]
    if field == "frame.length":
        return [record.length]
    if field == "protocol":
        return [record.protocol]
    if field == "ip.src":
        return [record.source_ip] if record.source_ip else []
    if field == "ip.dst":
        return [record.destination_ip] if record.destination_ip else []
    if field == "ip.addr":
        return [value for value in (record.source_ip, record.destination_ip) if value]
    if field == "eth.src":
        return [record.source_mac] if record.source_mac else []
    if field == "eth.dst":
        return [record.destination_mac] if record.destination_mac else []
    if field == "eth.addr":
        return [value for value in (record.source_mac, record.destination_mac) if value]
    if field == "tcp.srcport":
        return [record.source_port] if record.source_port is not None else []
    if field == "tcp.dstport":
        return [record.destination_port] if record.destination_port is not None else []
    if field == "tcp.port":
        return [
            value
            for value in (record.source_port, record.destination_port)
            if value is not None
        ]
    if field == "udp.srcport":
        return [record.source_port] if record.source_port is not None else []
    if field == "udp.dstport":
        return [record.destination_port] if record.destination_port is not None else []
    if field == "udp.port":
        return [
            value
            for value in (record.source_port, record.destination_port)
            if value is not None
        ]
    if field == "tcp.seq":
        return [record.tcp_seq] if record.tcp_seq is not None else []
    if field == "tcp.ack":
        return [record.tcp_ack] if record.tcp_ack is not None else []
    if field == "tcp.window":
        return [record.tcp_window] if record.tcp_window is not None else []
    if field == "tcp.len":
        return [record.tcp_payload_length]
    if field == "tcp.flags":
        return [record.tcp_flags] if record.tcp_flags is not None else []
    if field.startswith("tcp.flags."):
        if record.tcp_flags is None:
            return []
        bit = {
            "tcp.flags.syn": 0x002,
            "tcp.flags.ack": 0x010,
            "tcp.flags.fin": 0x001,
            "tcp.flags.rst": 0x004,
            "tcp.flags.psh": 0x008,
            "tcp.flags.urg": 0x020,
        }[field]
        return [bool(record.tcp_flags & bit)]
    if field == "dns.qname":
        values: list[object] = []
        if record.dns_query:
            values.append(record.dns_query)
        if record.dns_answers:
            values.extend(record.dns_answers)
        return values
    if field == "dns.qtype":
        return [record.dns_query_type] if record.dns_query_type is not None else []
    if field == "dns.rcode":
        return [record.dns_rcode] if record.dns_rcode is not None else []
    if field == "dns.response":
        return [record.dns_is_response] if record.dns_is_response is not None else []
    if field == "dns.id":
        return (
            [record.dns_transaction_id]
            if record.dns_transaction_id is not None
            else []
        )
    if field == "dns.answer":
        return list(record.dns_answers)
    if field == "http.host":
        return [record.http_host] if record.http_host else []
    if field == "http.method":
        return [record.http_method] if record.http_method else []
    if field == "http.uri":
        return [record.http_uri] if record.http_uri else []
    if field == "http.status":
        return [record.http_status] if record.http_status is not None else []
    if field == "arp.op":
        return [record.arp_op] if record.arp_op is not None else []
    if field == "vlan.id":
        return [record.vlan_id] if record.vlan_id is not None else []
    if field == "dhcp.type":
        return [record.dhcp_message_type] if record.dhcp_message_type else []
    if field == "dhcp.hostname":
        return [record.dhcp_hostname] if record.dhcp_hostname else []
    if field == "info":
        return [record.info]
    if field == "bookmark":
        return [bookmarked]
    return []


def _as_text(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return str(value)


def _parse_bool(text: str) -> bool | None:
    lowered = text.strip().casefold()
    if lowered in {"true", "yes", "on", "1"}:
        return True
    if lowered in {"false", "no", "off", "0"}:
        return False
    return None


def _cidr_match(value: str, text: str) -> bool | None:
    if "/" not in text:
        return None
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    try:
        return ipaddress.ip_address(value) in network
    except ValueError:
        return False


def _compare_values(
    field: str,
    left: object,
    operator: str,
    literal: _Literal,
) -> bool:
    if field in _BOOLEAN_FIELDS:
        right = _parse_bool(literal.text)
        if right is None:
            raise DisplayFilterError(f"{field} expects true or false")
        left_bool = bool(left)
        if operator in {"EQ", "GE", "LE"}:
            return left_bool == right
        if operator == "NE":
            return left_bool != right
        return False

    if field == "tcp.flags" and operator == "CONTAINS":
        try:
            names = tcp_flags_names(int(left))
        except (TypeError, ValueError):
            names = ""
        return literal.text.casefold() in names.casefold()

    if field == "dns.qtype" and not literal.is_number:
        type_number = _dns_type_number(literal.text)
        if type_number is not None:
            literal = _Literal(str(type_number), type_number, True)

    if field in _NUMERIC_FIELDS or isinstance(left, (int, float)) and not isinstance(left, bool):
        if literal.is_number and literal.number is not None:
            right_number = literal.number
        else:
            right_bool = _parse_bool(literal.text)
            if right_bool is not None:
                right_number = int(right_bool)
            else:
                try:
                    right_number = int(literal.text)
                except ValueError:
                    try:
                        right_number = float(literal.text)
                    except ValueError:
                        return False
        try:
            left_number = float(left)
        except (TypeError, ValueError):
            return False
        if operator == "EQ":
            return left_number == float(right_number)
        if operator == "NE":
            return left_number != float(right_number)
        if operator == "GT":
            return left_number > float(right_number)
        if operator == "LT":
            return left_number < float(right_number)
        if operator == "GE":
            return left_number >= float(right_number)
        if operator == "LE":
            return left_number <= float(right_number)
        if operator == "CONTAINS":
            return literal.text.casefold() in _as_text(left).casefold()
        return False

    left_text = _as_text(left)
    right_text = literal.text
    if field == "dns.qtype" and not literal.is_number:
        # dns.qtype == A is convenient and unambiguous.
        right_text = str(_dns_type_number(literal.text))
    if field in _IP_FIELDS and operator in {"EQ", "NE"}:
        cidr = _cidr_match(left_text, right_text)
        if cidr is not None:
            return cidr if operator == "EQ" else not cidr
    if operator == "EQ":
        return left_text.casefold() == right_text.casefold()
    if operator == "NE":
        return left_text.casefold() != right_text.casefold()
    if operator == "CONTAINS":
        return right_text.casefold() in left_text.casefold()
    if operator == "MATCHES":
        try:
            return re.search(right_text, left_text, re.IGNORECASE) is not None
        except re.error as exc:
            raise DisplayFilterError(f"Invalid regular expression: {exc}") from exc
    if operator in {"GT", "LT", "GE", "LE"}:
        if literal.is_number and literal.number is not None:
            try:
                if operator == "GT":
                    return float(left_text) > float(literal.number)
                if operator == "LT":
                    return float(left_text) < float(literal.number)
                if operator == "GE":
                    return float(left_text) >= float(literal.number)
                return float(left_text) <= float(literal.number)
            except ValueError:
                return False
        if operator == "GT":
            return left_text.casefold() > right_text.casefold()
        if operator == "LT":
            return left_text.casefold() < right_text.casefold()
        if operator == "GE":
            return left_text.casefold() >= right_text.casefold()
        return left_text.casefold() <= right_text.casefold()
    return False


def _dns_type_number(text: str) -> int | None:
    from netrix.core.protocol_classifier import DNS_TYPE_NAMES

    lowered = text.casefold()
    for number, name in DNS_TYPE_NAMES.items():
        if name.casefold() == lowered:
            return number
    try:
        return int(text)
    except ValueError:
        return None


def _compare_node(field: str, operator: str, literal: _Literal) -> Predicate:
    def predicate(record: PacketRecord, bookmarked: bool) -> bool:
        values = _field_values(record, field, bookmarked)
        if not values:
            return False
        results = [_compare_values(field, value, operator, literal) for value in values]
        if operator == "NE":
            return all(results)
        return any(results)

    return predicate


def _in_node(field: str, values: Sequence[_Literal]) -> Predicate:
    def predicate(record: PacketRecord, bookmarked: bool) -> bool:
        left_values = _field_values(record, field, bookmarked)
        if not left_values:
            return False
        for left in left_values:
            for literal in values:
                if field in _IP_FIELDS:
                    cidr = _cidr_match(_as_text(left), literal.text)
                    if cidr:
                        return True
                if _compare_values(field, left, "EQ", literal):
                    return True
        return False

    return predicate


def compile_display_filter(expression: str) -> Predicate:
    """Compile an expression into ``predicate(record, bookmarked)``.

    An empty or whitespace-only expression compiles to a predicate that accepts
    every packet.
    """
    if not expression or not expression.strip():
        return lambda record, bookmarked: True
    return _Parser(expression).parse()


def validate_display_filter(expression: str) -> str | None:
    """Return an error message for an invalid expression, or ``None``."""
    try:
        compile_display_filter(expression)
    except DisplayFilterError as exc:
        return str(exc)
    return None


def matches_expression(
    record: PacketRecord,
    expression: str,
    *,
    bookmarked: bool = False,
) -> bool:
    """Convenience helper used by tests and integrations."""
    return compile_display_filter(expression)(record, bookmarked)


def describe_expression(expression: str) -> str:
    """Render a compact human label for filter banners."""
    cleaned = " ".join(expression.split())
    return f"filter: {cleaned}" if cleaned else ""
