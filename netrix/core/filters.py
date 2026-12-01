"""Structured packet filtering with predictable AND semantics."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace

from netrix.core.display_filter import compile_display_filter
from netrix.core.packet_record import PacketRecord
from netrix.core.protocol_classifier import tcp_flags_names


@dataclass(frozen=True, slots=True)
class PacketFilter:
    """All active filter criteria. Empty fields are ignored."""

    search: str = ""
    protocol: str | None = None
    source_ip: str = ""
    destination_ip: str = ""
    source_port: int | None = None
    destination_port: int | None = None
    min_length: int | None = None
    max_length: int | None = None
    expression: str = ""
    bookmarked_only: bool = False

    def is_active(self) -> bool:
        return any(
            (
                self.search.strip(),
                self.protocol,
                self.source_ip.strip(),
                self.destination_ip.strip(),
                self.source_port is not None,
                self.destination_port is not None,
                self.min_length is not None,
                self.max_length is not None,
                self.expression.strip(),
                self.bookmarked_only,
            )
        )

    def clear(self) -> "PacketFilter":
        return PacketFilter()

    def descriptions(self) -> list[str]:
        parts: list[str] = []
        if self.search.strip():
            parts.append(f"search \u201c{self.search.strip()}\u201d")
        if self.protocol:
            parts.append(f"protocol = {self.protocol}")
        if self.source_ip.strip():
            parts.append(f"source contains {self.source_ip.strip()}")
        if self.destination_ip.strip():
            parts.append(f"destination contains {self.destination_ip.strip()}")
        if self.source_port is not None:
            parts.append(f"source port = {self.source_port}")
        if self.destination_port is not None:
            parts.append(f"destination port = {self.destination_port}")
        if self.min_length is not None:
            parts.append(f"length \u2265 {self.min_length}")
        if self.max_length is not None:
            parts.append(f"length \u2264 {self.max_length}")
        if self.expression.strip():
            parts.append(f"filter: {self.expression.strip()}")
        if self.bookmarked_only:
            parts.append("bookmarked only")
        return parts

    def to_dict(self) -> dict[str, object]:
        return {
            "search": self.search.strip(),
            "protocol": self.protocol,
            "source_ip_contains": self.source_ip.strip(),
            "destination_ip_contains": self.destination_ip.strip(),
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "expression": self.expression.strip(),
            "bookmarked_only": self.bookmarked_only,
        }

    def with_search(self, search: str) -> "PacketFilter":
        return replace(self, search=search)


def _search_haystack(record: PacketRecord) -> str:
    return " ".join(
        str(value)
        for value in (
            record.number,
            record.source_ip,
            record.destination_ip,
            record.source_mac,
            record.destination_mac,
            record.protocol,
            record.network_protocol,
            record.transport,
            record.source_port,
            record.destination_port,
            record.info,
        )
        if value is not None
    ).casefold()


def build_predicate(
    criteria: PacketFilter,
    *,
    allowed_numbers: frozenset[int] | set[int] | None = None,
    bookmarked_numbers: frozenset[int] | set[int] | None = None,
) -> Callable[[PacketRecord], bool]:
    search = criteria.search.strip().casefold()
    protocol = criteria.protocol.casefold() if criteria.protocol else None
    source_ip = criteria.source_ip.strip().casefold()
    destination_ip = criteria.destination_ip.strip().casefold()
    source_port = criteria.source_port
    destination_port = criteria.destination_port
    min_length = criteria.min_length
    max_length = criteria.max_length
    bookmarked_only = criteria.bookmarked_only
    bookmarked = bookmarked_numbers or frozenset()
    expression_predicate = (
        compile_display_filter(criteria.expression)
        if criteria.expression.strip()
        else None
    )

    def predicate(record: PacketRecord) -> bool:
        if allowed_numbers is not None and record.number not in allowed_numbers:
            return False
        if bookmarked_only and record.number not in bookmarked:
            return False
        if protocol and record.protocol.casefold() != protocol:
            return False
        if source_ip and source_ip not in (record.source_ip or "").casefold():
            return False
        if destination_ip and destination_ip not in (record.destination_ip or "").casefold():
            return False
        if source_port is not None and record.source_port != source_port:
            return False
        if destination_port is not None and record.destination_port != destination_port:
            return False
        if min_length is not None and record.length < min_length:
            return False
        if max_length is not None and record.length > max_length:
            return False
        if search and search not in _search_haystack(record):
            return False
        if expression_predicate is not None and not expression_predicate(
            record, record.number in bookmarked
        ):
            return False
        return True

    return predicate


def filter_records(
    records: Sequence[PacketRecord],
    criteria: PacketFilter,
    *,
    allowed_numbers: frozenset[int] | set[int] | None = None,
    bookmarked_numbers: frozenset[int] | set[int] | None = None,
) -> list[PacketRecord]:
    predicate = build_predicate(
        criteria,
        allowed_numbers=allowed_numbers,
        bookmarked_numbers=bookmarked_numbers,
    )
    return [record for record in records if predicate(record)]


def filter_indices(
    records: Sequence[PacketRecord],
    criteria: PacketFilter,
    *,
    allowed_numbers: frozenset[int] | set[int] | None = None,
    bookmarked_numbers: frozenset[int] | set[int] | None = None,
) -> list[int]:
    """Return indexes into ``records`` for efficient table-model updates."""
    predicate = build_predicate(
        criteria,
        allowed_numbers=allowed_numbers,
        bookmarked_numbers=bookmarked_numbers,
    )
    return [index for index, record in enumerate(records) if predicate(record)]


def protocol_options(records: Iterable[PacketRecord]) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for record in records:
        counts[record.protocol] = counts.get(record.protocol, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0].casefold()))
