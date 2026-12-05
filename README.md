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

## 55 tools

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

## OSINT and advanced diagnostics

NetForge implements its own infrastructure-focused OSINT tools, inspired by the [OSINT Framework](https://osintframework.com/) taxonomy rather than reproducing every external service. Includes RDAP using IANA bootstrap, filtered WHOIS, ASN registration, DNS resolver comparison, email-domain diagnostics, domain reports, local codecs and hashes, IP country/ASN and OUI evidence. Queries to public registries/resolvers disclose the queried infrastructure identifier to those services; offline utilities do not.

Install optional data files in data/ and set NETFORGE_COUNTRY_DB=/data/GeoLite2-Country.mmdb, NETFORGE_ASN_DB=/data/GeoLite2-ASN.mmdb and NETFORGE_OUI_CSV=/data/oui.csv as appropriate. These datasets are not bundled; obtain them under their respective licenses. Device identification is limited to observed metadata, not confirmed models or owners.

MTR and iPerf3 require configured authorized target ranges. iPerf3 requires your own listening server and runs a bounded short test. Live monitoring samples TCP every 5–60 seconds for up to one hour while the browser dialog is open; it offers state-change notifications when the browser permits them. It is not a persistent background or email alert system.

Local AI uses OLLAMA_URL and OLLAMA_MODEL; e.g. OLLAMA_URL=http://host.docker.internal:11434 and OLLAMA_MODEL=llama3.2. Configure a reachable local Ollama server yourself; remove secrets from diagnostic text. Outputs are suggestions, not verified diagnoses.

TCP stream coverage estimates unique sequence bytes and gaps per direction, with SYN/FIN/RST indicators. It does not expose raw streams or guarantee complete reassembly, particularly with wrapped sequence numbers or truncated captures. Wi-Fi access point views include signal, channel, retry, protected-frame and EAPOL metadata if present. No decryption or key recovery.

HTTP document/image recovery uses TShark's HTTP reassembly and exports a bounded ZIP of recognized PDF/PNG/JPEG/GIF objects from authorized captures. Recovered files are untrusted; inspect in isolation. No HTTPS decryption, arbitrary executable export or guarantee of completeness.

## Limitations and roadmap

No full feature parity with A-Packets: arbitrary HTTP object carving, complete session reassembly, historical certificate-chain validation, detailed OS/device model identification, full Wi-Fi handshake reconstruction and email alerts are not implemented. DNSSEC records are not cryptographically validated. The speed test measures local server throughput, not ISP bandwidth. Monitoring is browser-session based, not a persistent background service. Do not expose this development server publicly. Dedicated isolation, authentication and stricter resource controls are required for multi-user deployment.

## Development

```bash
python -m pip install -r requirements.txt
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Install TShark and Linux diagnostic commands separately if running without Docker. License: MIT.
