"""Network topology graph builder from captured packets."""

from __future__ import annotations

import ipaddress
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from netrix.core.packet_record import PacketRecord


def _classify_address(address: str) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        if address.lower() == "ff:ff:ff:ff:ff:ff":
            return "broadcast"
        return "mac"
    if ip.is_multicast:
        return "multicast"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    return "public"


@dataclass(slots=True)
class TopologyNode:
    address: str
    kind: str  # "private", "public", "multicast", "loopback", "broadcast", "mac"
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    protocols: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    peers: set[str] = field(default_factory=set)

    @property
    def total_packets(self) -> int:
        return self.packets_sent + self.packets_received

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent + self.bytes_received


@dataclass(slots=True)
class TopologyEdge:
    source: str
    destination: str
    packets: int = 0
    bytes: int = 0
    protocols: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)


@dataclass(slots=True)
class NetworkTopology:
    nodes: list[TopologyNode] = field(default_factory=list)
    edges: list[TopologyEdge] = field(default_factory=list)

    def node_map(self) -> dict[str, TopologyNode]:
        return {n.address: n for n in self.nodes}


def build_network_topology(records: Sequence[PacketRecord]) -> NetworkTopology:
    """Build a directed/annotated device & connection topology from ``records``."""
    nodes: dict[str, TopologyNode] = {}
    edges: dict[tuple[str, str], TopologyEdge] = {}

    def get_node(addr: str) -> TopologyNode:
        node = nodes.get(addr)
        if node is None:
            node = TopologyNode(address=addr, kind=_classify_address(addr))
            nodes[addr] = node
        return node

    for rec in records:
        src = rec.source_ip or rec.source_mac
        dst = rec.destination_ip or rec.destination_mac
        if not src or not dst:
            continue

        src_node = get_node(src)
        dst_node = get_node(dst)

        src_node.packets_sent += 1
        src_node.bytes_sent += rec.length
        src_node.protocols.add(rec.protocol)
        src_node.peers.add(dst)
        if rec.source_port is not None:
            src_node.ports.add(rec.source_port)

        dst_node.packets_received += 1
        dst_node.bytes_received += rec.length
        dst_node.protocols.add(rec.protocol)
        dst_node.peers.add(src)
        if rec.destination_port is not None:
            dst_node.ports.add(rec.destination_port)

        # Undirected edge key for cleaner visual graph, tracking total traffic between pair
        edge_key = (src, dst) if src <= dst else (dst, src)
        edge = edges.get(edge_key)
        if edge is None:
            edge = TopologyEdge(source=edge_key[0], destination=edge_key[1])
            edges[edge_key] = edge
        edge.packets += 1
        edge.bytes += rec.length
        edge.protocols.add(rec.protocol)
        if rec.destination_port is not None:
            edge.ports.add(rec.destination_port)

    node_list = sorted(nodes.values(), key=lambda n: (-n.total_bytes, -n.total_packets, n.address))
    edge_list = sorted(edges.values(), key=lambda e: (-e.bytes, -e.packets, e.source, e.destination))
    return NetworkTopology(nodes=node_list, edges=edge_list)
