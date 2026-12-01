NETRIX — Windows Portable Release
==================================

Quick Start
-----------
1. Extract the entire ZIP archive to a folder (for example, C:\Tools\Netrix).
   Do not run Netrix.exe directly from inside the compressed ZIP preview.
2. Double-click Netrix.exe (no Python installation is required).
3. To try the included demo captures immediately, use File -> Open Capture (Ctrl+O)
   and select samples\netrix-demo.pcap or samples\netrix-demo.pcapng, or drag and
   drop any .pcap / .pcapng / .cap file onto the window.

Offline Analysis vs. Live Capture & AI Assistant
------------------------------------------------
- Offline PCAP/PCAPNG analysis requires no drivers, admin rights, or internet access.
- Live Monitor (optional): To capture live packets on Windows, install Npcap
  (https://npcap.com/) with "Install Npcap in WinPcap API-compatible Mode" checked.
- AI Assistant: Runs locally offline by default. External AI providers are strictly
  opt-in and receive your question plus a redacted metadata summary (IPs, MACs,
  domains, and filenames pseudonymized), never raw PCAPs or payloads.

First-Launch Troubleshooting
----------------------------
- Windows Defender SmartScreen ("Windows protected your PC"):
  Because this open-source build is not commercially code-signed, click
  "More info" -> "Run anyway" on first launch.
- Antivirus false positive on PyInstaller executables:
  Extract to a dedicated folder and, if quarantined, verify the SHA-256 hash
  against the GitHub release and add an exclusion for Netrix.exe.
- Missing DLL / Qt platform plugin error:
  Ensure the entire extracted folder (including _internal\) stays together; do not
  move Netrix.exe out of its folder by itself.
- "No libpcap provider available" in Live Monitor:
  Normal when Npcap is not installed; offline file analysis continues to work.
