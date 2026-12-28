"""
Aegis AI — Local Host & Raw Interface Live Capture Agent

Streams live network telemetry from YOUR OWN authorized machine or lab network
to the Aegis AI dashboard via POST /api/v1/network/live-ingest.

Modes:
  --mode auto (default)  Uses raw packet sniffing (Scapy + CAP_NET_RAW/sudo) when
                         available; otherwise falls back automatically to zero-dependency
                         Linux /proc/net/tcp + /proc/net/udp socket monitoring.
  --mode pcap            Requires Scapy + elevated raw-socket permission (sudo / CAP_NET_RAW).
  --mode proc            Pure Python stdlib Linux socket monitor (no root, no pip installs).

Safety & Ethics:
- Use ONLY on machines and lab networks you own or have explicit authorization to monitor.
- Sends lightweight flow metadata only (no packet payloads, cookies, or passwords).
- Disabled on the server unless LIVE_INGEST_TOKEN is configured.

Usage:
    export AEGIS_URL="http://localhost:3000"
    export LIVE_INGEST_TOKEN="your-matching-secret-token"
    python3 backend/live_capture_agent.py --mode auto --batch-sec 2
    # Or for raw Wi-Fi/Ethernet packet capture (authorized lab):
    sudo -E python3 backend/live_capture_agent.py --mode pcap --iface eth0 --batch-sec 2
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from typing import Dict, List, Set, Tuple

try:
    from scapy.all import IP, TCP, UDP, ICMP, sniff  # type: ignore
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


FlowKey = Tuple[str, str, int, str]

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "06": "TIME_WAIT",
    "0A": "LISTEN",
}


def post_events(endpoint: str, token: str, events: List[dict]) -> None:
    if not events:
        return
    body = json.dumps({"events": events[:60]}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "aegis-live-agent/2.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status >= 400:
                print(f"[Aegis Live Agent] Server returned {resp.status}", file=sys.stderr)
    except urllib.error.HTTPError as exc:
        print(f"[Aegis Live Agent] HTTP {exc.code}: {exc.read(200).decode('utf-8', 'ignore')}", file=sys.stderr)
    except Exception as exc:
        print(f"[Aegis Live Agent] Send error: {exc}", file=sys.stderr)


def decode_hex_ipv4(hex_ip: str) -> str:
    if len(hex_ip) != 8:
        return "unknown"
    return ".".join(str(int(hex_ip[i:i + 2], 16)) for i in (6, 4, 2, 0))


def run_pcap_agent(endpoint: str, token: str, iface: str | None, batch_sec: float) -> None:
    if not HAS_SCAPY:
        print("Missing dependency for pcap mode: pip install scapy", file=sys.stderr)
        sys.exit(1)

    print(f"[Aegis Live Agent] Raw packet capture mode (Scapy) iface={iface or 'default'} -> {endpoint}")
    while True:
        counts: Dict[FlowKey, dict] = defaultdict(lambda: {"packets": 0, "bytes": 0, "syn": 0})
        start_ts = time.time()

        def handle_pkt(pkt) -> None:
            if IP not in pkt:
                return
            src = pkt[IP].src
            dst = pkt[IP].dst
            size = int(len(pkt))
            proto = "OTHER"
            dport = 0
            syn = 0
            if TCP in pkt:
                proto = "TCP"
                dport = int(pkt[TCP].dport)
                if int(pkt[TCP].flags) & 0x02:
                    syn = 1
            elif UDP in pkt:
                proto = "UDP"
                dport = int(pkt[UDP].dport)
            elif ICMP in pkt:
                proto = "ICMP"
            entry = counts[(src, dst, dport, proto)]
            entry["packets"] += 1
            entry["bytes"] += size
            entry["syn"] += syn

        sniff(iface=iface, prn=handle_pkt, store=False, timeout=batch_sec)
        duration_ms = max(1, int((time.time() - start_ts) * 1000))

        events = []
        for (src, dst, dport, proto), stats in list(counts.items())[:60]:
            extra_flags = []
            if stats["syn"] >= 40:
                extra_flags.append(f"SYN burst ({stats['syn']})")
            events.append({
                "method": proto,
                "path": f"{dst}:{dport}" if dport else dst,
                "protocol": proto,
                "statusCode": 200,
                "latencyMs": duration_ms,
                "bytes": stats["bytes"],
                "clientIp": src,
                "dstPort": dport,
                "extraFlags": extra_flags,
            })

        post_events(endpoint, token, events)


def read_proc_sockets(seen: Set[str]) -> List[dict]:
    events: List[dict] = []
    for proto, proc_path in (("TCP", "/proc/net/tcp"), ("UDP", "/proc/net/udp")):
        if not os.path.exists(proc_path):
            continue
        try:
            with open(proc_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue

        for line in lines:
            cols = line.strip().split()
            if len(cols) < 4:
                continue
            local_hex, rem_hex, state_hex = cols[1], cols[2], cols[3].upper()
            try:
                _, lport_hex = local_hex.split(":")
                rip_hex, rport_hex = rem_hex.split(":")
                lport = int(lport_hex, 16)
                rport = int(rport_hex, 16)
                rip = decode_hex_ipv4(rip_hex)
            except ValueError:
                continue

            state = TCP_STATES.get(state_hex, "ACTIVE" if proto == "UDP" else "OTHER")
            if state == "LISTEN" and rport == 0:
                continue
            key = f"{proto}:{state}:{lport}:{rip}:{rport}"
            if key in seen:
                continue
            seen.add(key)
            extra = ["Half-open SYN_RECV handshake"] if state == "SYN_RECV" else []
            events.append({
                "method": proto,
                "path": f"{rip}:{rport} (local :{lport})",
                "protocol": proto,
                "statusCode": 102 if state == "SYN_RECV" else 200,
                "latencyMs": 0,
                "bytes": 0,
                "clientIp": rip,
                "dstPort": rport or lport,
                "extraFlags": extra,
            })
            if len(events) >= 60:
                return events

    if len(seen) > 1000:
        seen.clear()
    return events


def run_proc_agent(endpoint: str, token: str, batch_sec: float) -> None:
    print(f"[Aegis Live Agent] Unprivileged /proc/net socket monitor -> {endpoint}")
    seen: Set[str] = set()
    while True:
        events = read_proc_sockets(seen)
        if events:
            post_events(endpoint, token, events)
        time.sleep(batch_sec)


def can_open_raw_socket() -> bool:
    import socket
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        sock.close()
        return True
    except (OSError, AttributeError):
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Aegis AI authorized live network capture agent.")
    parser.add_argument("--mode", choices=["auto", "pcap", "proc"], default="auto", help="Capture mode")
    parser.add_argument("--iface", default=None, help="Network interface for pcap mode (e.g., eth0, wlan0)")
    parser.add_argument("--batch-sec", type=float, default=2.0, help="Aggregation window in seconds")
    args = parser.parse_args()

    aegis_url = os.environ.get("AEGIS_URL", "").strip()
    token = os.environ.get("LIVE_INGEST_TOKEN", "").strip()
    if not aegis_url or not token:
        print("Error: set AEGIS_URL and LIVE_INGEST_TOKEN environment variables first.", file=sys.stderr)
        sys.exit(1)

    endpoint = f"{aegis_url.rstrip('/')}/api/v1/network/live-ingest"
    batch_sec = max(1.0, min(30.0, args.batch_sec))

    if args.mode == "pcap":
        run_pcap_agent(endpoint, token, args.iface, batch_sec)
    elif args.mode == "proc":
        run_proc_agent(endpoint, token, batch_sec)
    else:
        if HAS_SCAPY and can_open_raw_socket():
            run_pcap_agent(endpoint, token, args.iface, batch_sec)
        elif os.path.exists("/proc/net/tcp"):
            run_proc_agent(endpoint, token, batch_sec)
        else:
            print("Error: raw capture requires Scapy + CAP_NET_RAW, and /proc/net/tcp is not available on this OS.", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
