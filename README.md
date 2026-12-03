# NETRIX

**Local-first packet capture analysis, diagnostics, and live monitoring for Windows, macOS and Linux.**

Netrix is a desktop application for inspecting `.pcap` and `.pcapng` files and
optionally monitoring live network interfaces. It parses captures locally, shows a
sortable packet table, reconstructs TCP streams, evaluates display-filter expressions,
correlates DNS, visualizes network topology, runs explainable anomaly detection,
and exports CSV, JSON, Markdown, or filtered PCAP files.

Offline file analysis never opens a network connection. Live capture is optional
and requires Npcap/libpcap. The AI Assistant runs locally offline by default; if an
external AI provider is explicitly opted into, your question and a redacted metadata
summary (with IP addresses, MAC addresses, domains, and capture filenames
pseudonymized) are sent to the configured provider (never raw PCAPs or packet
payloads). Netrix does not inject packets, scan hosts, decrypt TLS, or execute
payloads.

![Packets workspace](docs/screenshots/packets.png)

## Highlights

- **Local-first & privacy-conscious** — offline PCAP/PCAPNG analysis requires no
  cloud service, account, telemetry, or network access. Optional external AI sends
  redacted metadata summaries only when explicitly enabled.
- **Advanced packet analysis** — Follow TCP Stream, display-filter expressions
  (`tcp.port == 443 and ip.src == 192.168.1.10`), packet bookmarks with notes,
  DNS correlation, capture comparison, packet timeline, and filtered PCAP export.
- **Diagnostics & visualization** — interactive network topology map, TCP
  performance analyzer, protocol insights (ARP, DHCP, VLAN, IPv6, HTTP, TLS SNI),
  and explainable anomaly detection with Markdown/JSON investigation reports.
- **Optional live monitoring** — interface selection, BPF capture filters, live
  rate/protocol stats, configurable alert thresholds, bounded memory retention with
  incremental temp PCAP spooling, and PCAP export.
- **Fast packet table** — packet number, UTC timestamp, source, destination,
  protocol, wire length, ports, and a concise summary. Every column is sortable.
- **Lazy inspector** — Ethernet, IPv4, IPv6, ARP, TCP, UDP, ICMP, ICMPv6, DNS and
  plain-text HTTP metadata, plus a bounded hex/ASCII view of captured bytes.
- **Structured filters** — protocol, source/destination address substring,
  source/destination port, minimum/maximum length, and full-text search. All
  active criteria are combined with AND.
- **Bidirectional conversations** — TCP and UDP grouped by transport plus the
  unordered `IP:port` pair, with per-direction packet/byte totals, first/last
  timestamps, and duration.
- **Capture-derived analytics** — protocol distribution, top talkers, packet-size
  distribution, and traffic over time. Nothing is hardcoded or sampled.
- **Useful exports** — filtered packets to CSV, conversations to CSV, and a
  structured session report to JSON.
- **Desktop conveniences** — recent files, dark/light theme, adjustable packet
  limit, background loading with progress and cancel, keyboard shortcuts.

| Conversations | Analytics |
| --- | --- |
| ![Conversations](docs/screenshots/conversations.png) | ![Analytics](docs/screenshots/analytics.png) |

## Requirements

- Python **3.11 or newer** (developed and verified with Python 3.12.10)
- Windows 10/11, a modern Linux desktop, or macOS
- No Npcap, WinPcap, libpcap, administrator rights, or network driver is required
  for offline file analysis

Runtime dependencies are pinned loosely in `requirements.txt`:

| Package | Purpose |
| --- | --- |
| PySide6 | Qt desktop UI |
| Scapy | PCAP/PCAPNG dissection |
| Matplotlib | Analytics charts |

## Setup

From the project directory (`C:\Users\rithv\Documents\Netrix`):

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, call the interpreter directly instead:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

### Run

```powershell
python main.py
python main.py samples\netrix-demo.pcap
python -m netrix samples\netrix-demo.pcapng
```

The app opens on **Home**, where you can choose a capture or pick a recent file.
Use **File → Open capture…** (`Ctrl+O`) at any time.

### Demo captures

Two synthetic captures are included so the app can be exercised without personal
traffic:

- `samples/netrix-demo.pcap`
- `samples/netrix-demo.pcapng`

They contain 18 packets covering ARP, DNS, TCP, HTTP metadata, ICMP, ICMPv6, UDP,
and an unknown EtherType. Regenerate them with:

```powershell
python scripts\make_sample_capture.py
```

## Using Netrix

### 1. Open a capture

Select **Open capture…** or drop a recent file from Home. Parsing runs in a
background thread with a progress overlay. **Cancel** stops the worker and leaves
the current capture untouched. A malformed packet is skipped and counted; a
malformed file produces a clear error instead of a crash.

The capture header shows:

- total and visible packet counts
- total bytes on wire
- capture span (first to last timestamp)
- file size and link-layer type
- parse time and any capture warnings

### 2. Browse packets

Select a row to inspect it. The inspector rebuilds layers from the retained raw
bytes and displays:

- a structured layer tree (`Frame`, `Ether`, `IP`/`IPv6`, `TCP`/`UDP`, `DNS`,
  `HTTP`, and so on)
- field/value pairs for each layer
- a whitespace-safe, length-limited hex/ASCII dump

Payload bytes are never interpreted as instructions and never rendered as live
markup. **Copy details** copies the layer tree; **Copy hex** copies the dump.

### 3. Search and filter

The toolbar search box performs a case-insensitive substring match across packet
number, addresses, MAC addresses, protocol, transport, ports, and summary text.

The **Filters** panel adds independent criteria:

| Field | Semantics |
| --- | --- |
| Protocol | Exact match, case-insensitive |
| Source address | Case-insensitive substring of the source IP |
| Destination address | Case-insensitive substring of the destination IP |
| Source port | Exact integer match |
| Destination port | Exact integer match |
| Minimum length | Wire length ≥ value |
| Maximum length | Wire length ≤ value |

All non-empty criteria are ANDed. For example, protocol `TCP` plus source address
`10.0.0.1` plus destination port `443` shows only TCP packets from that host to
port 443. **Clear filters** resets search, fields, and any conversation filter.

Only network-layer addresses participate in the address filters; MAC-only packets
can still be found by search.

### 4. Conversations

Conversations are computed from the records currently passing the search, field
filters, and conversation selection:

- **TCP and UDP** are grouped by transport (`TCP` or `UDP`) plus the two
  unordered `(IP, port)` endpoints. Reverse-direction packets join the same
  conversation. Two flows that share an IP but use different ports are kept
  separate.
- **Portless protocols** (ICMP, ICMPv6, ARP, and anything else without a TCP/UDP
  transport) are grouped by protocol plus the unordered host pair, using IP when
  available and falling back to MAC.
- Endpoint A is the lexicographically smaller endpoint; directional totals follow
  that displayed A/B order.
- Packets without usable endpoints are still counted in a protocol-level group.

Application protocols do not split conversations: DNS over UDP is part of a UDP
conversation, and HTTP over TCP is part of a TCP conversation. Select a
conversation and choose **Filter packets to selection** to see exactly its packets;
**Clear conversation filter** restores the structured-filter view.

### 5. Analytics

Charts are computed lazily from the currently visible (filtered) records:

- **Protocol distribution** — packet count by classified protocol.
- **Top talkers** — hosts ranked by total bytes sent plus received. IP is used when
  present, otherwise MAC.
- **Packet-size distribution** — wire lengths in `0–63`, `64–127`, `128–255`,
  `256–511`, `512–1023`, `1024–1513`, and `1514+` buckets.
- **Traffic over time** — packet and byte totals in adaptive time buckets (at most
  about 120 buckets), with UTC labels.

Records without timestamps still contribute to packet counts, protocol totals,
host totals, and size bins, but cannot appear on the timeline.

### 6. Export

Use the **Export** menu or **File → Export**:

- **Filtered packets to CSV** — exactly the visible packet rows.
- **Conversations to CSV** — all conversations for the current filter state.
- **Session summary to JSON** — capture metadata, active filters, current
  analytics, and up to 1,000 conversations ordered by total bytes.

Exports are UTF-8. CSV uses minimal quoting with CRLF line endings, so commas,
quotes, and newlines in summaries round-trip correctly. JSON uses UTF-8 with an
indented, key-sorted structure and a trailing newline. Exported data contains
metadata only — never raw payload bytes.

### Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+O` | Open capture |
| `Ctrl+W` | Close capture |
| `Ctrl+F` | Focus search |
| `Ctrl+Shift+X` | Clear filters |
| `Ctrl+T` | Toggle dark/light theme |
| `Ctrl+Shift+P` | Export filtered packets |
| `Ctrl+Shift+C` | Export conversations |
| `Ctrl+Shift+J` | Export session JSON |
| `Ctrl+1` … `Ctrl+5` | Home / Packets / Conversations / Analytics / About |
| `F1` | Shortcut list |

## Architecture

Netrix separates parsing, aggregation, persistence, and UI so no window contains
network logic.

```text
main.py                     Launcher
netrix/
  __main__.py               python -m netrix
  version.py                Single version source
  app/
    application.py          QApplication bootstrap and CLI
    config.py               Names, paths, limits, preference keys
    controller.py           Capture lifecycle, filters, bookmarks, exports
    live_worker.py          QThread live-capture wrapper (AsyncSniffer)
    worker.py               QThread wrapper around the file parser
  core/
    ai_assistant.py         Local-first AI engine, NL-to-filter, redaction
    analytics.py            Protocol/host/size/time aggregation
    anomaly_detector.py     Explainable anomaly detection & report builder
    capture_compare.py      Side-by-side PCAP/PCAPNG diffing
    conversations.py        Bidirectional grouping and totals
    display_filter.py       Display-filter expression parser & compiler
    dns_correlation.py      DNS query/response matching & intelligence
    exporters.py            CSV, JSON, and filtered PCAP writers
    filters.py              PacketFilter, search, and expression evaluation
    formatting.py           Safe display formatting
    hexdump.py              Bounded hex/ASCII renderer
    live_capture.py         Interface discovery, link-type inference, temp PCAP buffer
    packet_parser.py        Scapy reader, field extraction, lazy layer rebuild
    packet_record.py        Immutable PacketRecord and CaptureSession
    protocol_classifier.py  Protocol labels, HTTP/DNS/ICMP/DHCP helpers
    protocol_insights.py    ARP, DHCP, VLAN, IPv6, HTTP, TLS SNI metadata
    tcp_diagnostics.py      Retransmissions, dup ACKs, OOO, resets, handshakes
    tcp_stream.py           Follow TCP Stream reassembly
    timeline.py             Chronological buckets and notable events
    topology.py             Device and connection topology graph
  data/
    settings_repository.py  SQLite recents, preferences, and packet bookmarks
  ui/
    main_window.py          Shell, navigation, menus, dialogs
    home_view.py            Welcome, Try Demo Capture, and recent files
    capture_view.py         Packet table, display filters, bookmarks, inspector
    conversations_view.py   Conversation table and overview
    analytics_view.py       Chart page
    topology_view.py        Network topology map and device statistics
    diagnostics_view.py     Anomaly report, DNS, TCP analyzer, insights, timeline
    compare_view.py         Capture comparison view
    live_view.py            Live network monitor and alerts
    assistant_view.py       Netrix AI Assistant view
    about_view.py           Preferences, scope, notices
    theme.py                Dark/light palettes, QSS, vector logo
    dialogs/                Follow TCP Stream dialog
    models/                 QAbstractTableModel implementations
    widgets/                Filter panel, inspector, charts, overlays
scripts/
  make_sample_capture.py    Regenerates synthetic demo captures
  make_edge_case_captures.py Generates edge-case test captures in samples/test_cases/
  gui_smoke.py              Headless end-to-end UI check across all pages
tests/                      Pytest suite
```

### Data flow

1. `CaptureWorker` calls `read_capture()` on a background `QThread`.
2. `read_capture()` validates the file magic, streams packets with Scapy's
   `PcapReader`, normalizes link types, and builds `PacketRecord` objects.
3. Each record keeps its raw captured bytes, so the inspector can rebuild layers
   lazily instead of storing Scapy object graphs for every packet.
4. `CaptureController` owns the session, the active filter, the visible index list,
   derived conversations, and a lazily invalidated analytics cache.
5. Qt table models receive filtered index arrays, not copied records.
6. The UI renders state and emits intent; it never parses or aggregates packets.

## Supported formats and protocols

**Files:** classic PCAP (all four endian/microsecond-nanosecond magic variants)
and PCAPNG, including captures with multiple link types. Files are also accepted
with `.cap` and other extensions when the content magic is valid.

**Link/network/transport layers:** Ethernet, Linux cooked capture (SLL/SLL2),
BSD loopback, raw IP, IPv4, IPv6, ARP, TCP, UDP, ICMP, ICMPv6.

**Application metadata:** DNS query/response names, types, and rcodes; plain-text
HTTP/1.x request and response lines and headers; TCP flags and sequence/ack
summaries; ICMP echo and error types.

**Unknown or unsupported layers** are displayed safely as generic layer/byte
information rather than being guessed. IPv4 fragments are flagged and are not
reassembled.

## Limits and intentional non-features

Netrix is an educational analyzer, not a Wireshark replacement.

- **Offline file analysis needs no driver.** Live capture is optional and requires
  Npcap (Windows, WinPcap API-compatible mode) or libpcap with capture permissions.
- **No packet injection, active scanning, TLS decryption, or credential extraction.**
- **Local-first AI.** The AI Assistant uses a deterministic offline engine by default.
  External LLM providers are opt-in only and receive redacted metadata summaries,
  never raw PCAP files or packet payloads.
  execution.**
- **No BPF/display-filter language.** Filtering uses the structured fields and
  substring search described above.
- **No stream reassembly or TCP desegmentation.** HTTP metadata is recognized only
  when a single packet contains the start of a plain-text HTTP message.
- **No advanced dissectors** for SCTP, QUIC, 802.11 management details, or
  application protocols beyond the documented DNS/HTTP helpers.
- **Memory is bounded by a packet limit.** The default is 250,000 packets
  (configurable from 1,000 to 1,000,000 in **About & preferences**). When the limit
  is reached, parsing stops and a warning is shown. Lower the limit for very large
  captures.
- **Timestamps are shown in UTC.** Missing or non-finite timestamps display as a
  dash and are excluded from time ranges and timeline buckets.
- **Pathological or malformed files** may yield warnings, skipped records, or an
  error dialog; no capture is trusted as well-formed.
- **Recent files are convenience metadata.** A moved or deleted file remains in
  the list but is marked unavailable and cannot be opened until it reappears.

## Local data

Settings live in a local SQLite database:

```text
%APPDATA%\Netrix\netrix.sqlite3        (Windows)
~/.local/share/Netrix/netrix.sqlite3   (Linux, platform data dir)
~/Library/Application Support/Netrix/  (macOS)
```

Override the directory with the `NETRIX_DATA_DIR` environment variable. The
database stores only the theme, packet limit, last directory, and recent file
paths/timestamps. It never stores packet contents. If SQLite cannot be opened,
the repository falls back to in-memory settings for the session.

## Testing and verification

Install development dependencies:

```powershell
python -m pip install -r requirements-dev.txt
```

Run the automated suite:

```powershell
python -m pytest -q
```

The suite covers:

- PCAP and PCAPNG parsing, progress/cancel, truncated files, malformed magic,
  missing timestamps, fragments, IPv4/IPv6/ARP/DNS/HTTP/ICMP/unknown protocols
- inspector layer rebuilding and safe handling of unparseable bytes
- filter AND semantics, substring search, ports, lengths, sorting options
- bidirectional conversation grouping, direction totals, port isolation, MAC
  fallback, missing endpoints
- analytics totals, top talkers, size buckets, timeline buckets, empty captures
- CSV/JSON escaping, headers, empty exports, error wrapping
- settings persistence, recents ordering/dedup/limit, missing paths, validation,
  in-memory fallback
- controller state transitions, filter cache invalidation, exports, preferences
- formatting, hexdump limits, HTTP/DNS/ICMP classification

Static checks and a headless UI smoke test:

```powershell
python -m compileall -q netrix main.py scripts
$env:QT_QPA_PLATFORM = 'offscreen'
python scripts\gui_smoke.py samples\netrix-demo.pcap --output build\gui-smoke
```

`gui_smoke.py` loads a capture, visits every page, exercises a protocol filter and
a conversation filter, toggles the theme, saves screenshots, and exits non-zero on
failure.

## Windows packaging

Build a self-contained windowed executable with PyInstaller:

```powershell
python -m pip install -r requirements-dev.txt
python -m PyInstaller --noconfirm --clean --windowed --name Netrix `
  --collect-all scapy --collect-submodules matplotlib.backends `
  --distpath dist --workpath build\pyinstaller --specpath build main.py
```

The result is `dist\Netrix\Netrix.exe`. Launch it with or without a capture:

```powershell
.\dist\Netrix\Netrix.exe
.\dist\Netrix\Netrix.exe samples\netrix-demo.pcap
```

`--collect-all scapy` intentionally includes Scapy's optional modules and their
dependencies, so the one-folder bundle is about 290 MB. Startup from an SSD is a
few seconds on the first run.

Packaging smoke check. With a capture, exit code `0` means the capture loaded,
analytics rendered, filters applied and cleared, and all three export formats were
written inside the bundled app:

```powershell
$env:QT_QPA_PLATFORM = 'offscreen'
Start-Process -FilePath .\dist\Netrix\Netrix.exe `
  -ArgumentList 'samples\netrix-demo.pcap','--smoke-test' -Wait -PassThru |
  Select-Object ExitCode
```

The first launch may take a few seconds longer while Qt and Scapy initialize.

## Troubleshooting

| Symptom | Explanation / fix |
| --- | --- |
| `WARNING: No libpcap provider available` | Scapy is reporting that no live-capture provider (e.g. Npcap on Windows) is installed. Offline PCAP/PCAPNG analysis still works normally; install Npcap in WinPcap API-compatible mode to enable Live Monitor. |
| `Could not load the Qt platform plugin "windows"` | The Qt platform plugin was not bundled correctly; rebuild from a clean environment with the packaging command above. |
| `python` is not recognized | Use `py -3.11` or the full path to `.venv\Scripts\python.exe`. |
| Capture takes a long time to open | Parsing is single-pass and memory-bounded but still proportional to packet count. Lower **Maximum packets per capture** in About & preferences. |
| A recent file cannot be opened | The file was moved or deleted. Remove it from the list or reopen the new location. |
| Empty table after filtering | Criteria are ANDed. Clear filters and reapply one field at a time. |
| No HTTP layer shown | HTTP metadata is only recognized for plain-text HTTP/1.x at the start of a packet; encrypted or split streams are not reassembled. |

## License

MIT. See [LICENSE](LICENSE).

Third-party components retain their own licenses: Python, PySide6/Qt, Scapy,
Matplotlib, and SQLite. Capture files are processed locally and never uploaded.
