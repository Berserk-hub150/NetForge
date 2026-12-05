# NetForge

**Understand your network.** A free, self-hosted network engineering and PCAP investigation toolbox.

[![CI](https://github.com/Berserk-hub150/NetForge/actions/workflows/ci.yml/badge.svg)](https://github.com/Berserk-hub150/NetForge/actions/workflows/ci.yml)

## Start

```bash
git clone https://github.com/Berserk-hub150/NetForge.git
cd NetForge
docker compose up --build
```

Open http://localhost:8000. Docker installs TShark, ping, traceroute and iproute2. The service is bound to the local machine. Active diagnostics are restricted to loopback by default; copy .env.example to .env and configure only explicit networks you administer or are authorized to test. Docker diagnostics originate in the container, not the browser; its interfaces and routes may differ from your host.

## 32 tools

- Diagnostics: fast analysis, ping, traceroute, TCP latency, jitter, ICMP loss, TCP connectivity, bounded port availability.
- DNS: records, reverse, MX, SPF, DMARC, DS/DNSKEY inspection.
- IP: subnet, CIDR range, membership, IP classification, binary converter, VLSM, MAC flags.
- Infrastructure: interfaces, counters, routes, neighbor cache, TLS, HTTP HEAD, cURL builder, sampled service monitor.
- Traffic: PCAP investigation, browser-to-local-server speed.

## PCAP investigation

Inspired by the workflow of A-Packets, with a private local report and no proprietary code. Upload your authorized PCAP/PCAPNG (25 MB, 50,000 frames maximum). TShark decodes selected fields and the dashboard provides:

- Findings, protocol distribution, host graph, host/connection/flow tables, byte timeline and observed SYN-ACK ports.
- DNS queries/errors, TLS handshake metadata, HTTP methods/status/content type/length.
- ARP mappings/conflicts, Ethernet addresses, Wi-Fi SSIDs/EAPOL indicators, service discovery and protocol summaries.
- TCP retransmission/duplicate ACK/lost-segment indications and ACK RTT.
- Plaintext-protocol exposure indicators, searchable packet metadata, JSON export.

Reports remain in browser session memory and temporary server files are deleted. The graph displays the top 40 hosts; report tables and timeline are capped. Unsupported fields depend on TShark version. Findings are heuristics, not proof of compromise. HTTP file rows are metadata only. TLS is not decrypted; no credential/hash extraction or raw payload export is performed.

## Limitations and roadmap

No full feature parity with A-Packets: HTTP body/file carving, complete session reassembly, historical certificate-chain validation, detailed OS/vendor/geolocation enrichment, full Wi-Fi handshake reconstruction and email alerts are not implemented. DNSSEC records are not cryptographically validated. The speed test measures local server throughput, not ISP bandwidth. Monitoring is a five-sample test, not a background service. Do not expose this development server publicly. Dedicated isolation, authentication and stricter resource controls are required for multi-user deployment.

## Development

```bash
python -m pip install -r requirements.txt
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Install TShark and Linux diagnostic commands separately if running without Docker. License: MIT.
