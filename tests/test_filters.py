"""Structured filter and search behavior."""

from __future__ import annotations

import pytest

from netrix.core.filters import (
    PacketFilter,
    build_predicate,
    filter_indices,
    filter_records,
    protocol_options,
)


def test_inactive_filter_matches_everything(mixed_records) -> None:
    criteria = PacketFilter()
    assert criteria.is_active() is False
    assert len(filter_records(mixed_records, criteria)) == len(mixed_records)
    assert filter_indices(mixed_records, criteria) == list(range(len(mixed_records)))


def test_protocol_filter_is_case_insensitive(mixed_records) -> None:
    criteria = PacketFilter(protocol="tcp")
    assert criteria.is_active() is True
    matched = filter_records(mixed_records, criteria)
    assert [record.number for record in matched] == [1, 2]
    assert "protocol = tcp" in criteria.descriptions()


def test_ip_substring_filters(mixed_records) -> None:
    matched = filter_records(mixed_records, PacketFilter(source_ip="10.0.0.1"))
    assert [record.number for record in matched] == [1, 3, 5, 6]

    matched = filter_records(mixed_records, PacketFilter(destination_ip="10.0.0.3"))
    assert [record.number for record in matched] == [3]

    combined = filter_records(
        mixed_records,
        PacketFilter(source_ip="10.0.0.1", destination_ip="10.0.0.3"),
    )
    assert [record.number for record in combined] == [3]


def test_port_and_length_filters(mixed_records) -> None:
    matched = filter_records(mixed_records, PacketFilter(destination_port=80))
    assert [record.number for record in matched] == [1, 6]

    matched = filter_records(mixed_records, PacketFilter(source_port=50001))
    assert [record.number for record in matched] == [3]

    matched = filter_records(mixed_records, PacketFilter(min_length=100, max_length=300))
    assert [record.number for record in matched] == [1, 2]

    matched = filter_records(mixed_records, PacketFilter(min_length=501))
    assert matched == []


def test_filters_combine_with_and_semantics(mixed_records) -> None:
    criteria = PacketFilter(
        protocol="HTTP",
        source_ip="10.0.0.1",
        destination_port=80,
        min_length=400,
    )
    matched = filter_records(mixed_records, criteria)
    assert [record.number for record in matched] == [6]

    # One failing clause removes the match even when everything else fits.
    conflicting = PacketFilter(
        protocol="TCP",
        source_ip="10.0.0.1",
        destination_port=80,
        min_length=400,
    )
    assert filter_records(mixed_records, conflicting) == []


def test_search_matches_source_info_and_number(mixed_records) -> None:
    assert [r.number for r in filter_records(mixed_records, PacketFilter(search="example.org"))] == [3, 4]
    assert [r.number for r in filter_records(mixed_records, PacketFilter(search="10.0.0.5"))] == [6]
    assert [r.number for r in filter_records(mixed_records, PacketFilter(search="ping"))] == [5]
    assert filter_records(mixed_records, PacketFilter(search="nothing-here")) == []


def test_search_is_trimmed_and_case_folded(mixed_records) -> None:
    criteria = PacketFilter(search="  gEt / hTtP  ")
    assert [r.number for r in filter_records(mixed_records, criteria)] == [1]


def test_allowed_numbers_restricts_first(mixed_records) -> None:
    criteria = PacketFilter(search="10.0.0.1")
    allowed = frozenset({3, 5})
    matched = filter_records(mixed_records, criteria, allowed_numbers=allowed)
    assert [record.number for record in matched] == [3, 5]


def test_predicate_can_be_reused(mixed_records) -> None:
    predicate = build_predicate(PacketFilter(destination_port=53))
    assert [record.number for record in mixed_records if predicate(record)] == [3]


def test_descriptions_and_serialization() -> None:
    criteria = PacketFilter(
        search="abc",
        protocol="TCP",
        source_ip="10.",
        destination_ip="10.0.0.2",
        source_port=1234,
        destination_port=80,
        min_length=40,
        max_length=1500,
    )
    descriptions = criteria.descriptions()
    assert "search \u201cabc\u201d" in descriptions
    assert "protocol = TCP" in descriptions
    assert "source port = 1234" in descriptions
    assert "length \u2265 40" in descriptions
    assert "length \u2264 1500" in descriptions
    assert criteria.to_dict()["source_ip_contains"] == "10."
    assert criteria.with_search("replaced").search == "replaced"
    assert criteria.with_search("replaced").protocol == "TCP"


def test_protocol_options_are_count_sorted(mixed_records) -> None:
    options = protocol_options(mixed_records)
    assert options[0] == ("TCP", 2)
    assert ("UDP", 1) in options
    assert ("HTTP", 1) in options
    assert [count for _, count in options] == sorted((c for _, c in options), reverse=True)


def test_filter_indices_match_records(mixed_records) -> None:
    criteria = PacketFilter(min_length=90)
    indices = filter_indices(mixed_records, criteria)
    records = filter_records(mixed_records, criteria)
    assert [mixed_records[index] for index in indices] == records
    assert len(indices) == 4


@pytest.mark.parametrize(
    ("criteria", "active"),
    [
        (PacketFilter(), False),
        (PacketFilter(search="   "), False),
        (PacketFilter(search="x"), True),
        (PacketFilter(protocol="TCP"), True),
        (PacketFilter(source_port=0), True),
        (PacketFilter(max_length=0), True),
    ],
)
def test_is_active(criteria: PacketFilter, active: bool) -> None:
    assert criteria.is_active() is active
