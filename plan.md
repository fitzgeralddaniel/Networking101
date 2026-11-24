# Networking101 — Implementation Plan (`Astro + Starlight` + Deterministic `scapy` / `tshark` Labs)

## 1. Course Mission & Architectural Constraints

Build a comprehensive, static-friendly, web-based **Networking Fundamentals Course** in `/home/fitz/Networking101` powered by **Astro + Starlight** (MDX), lightweight interactive browser widgets (Astro components backed by pure TypeScript domain modules), dedicated instructor resources, and deterministic **Python (`scapy` + `tshark`)** `.pcap` packet capture labs.

- **Strictly Web-Native (No `.pptx`):** Do **not** generate PowerPoint (`.pptx`) files anywhere in the repository. All lectures, diagrams, labs, instructor guides, and review exercises live in Markdown/MDX, Mermaid/SVG, and interactive Astro components, enforced by an automated build check.
- **Zero Unverified or Hallucinated Protocol Claims:** Every protocol header layout, flag bit, filter syntax, calculation, and CLI output must be verified against authoritative RFCs/specifications and empirically tested against generated `.pcap` captures via `scapy`, `tshark`, `tcpdump`, and automated lesson-claim assertions.
- **Single-Source Deterministic Labs:** Never hand-write raw binary `.pcap` bytes. Every `.pcap` is generated deterministically in Python with `scapy`, checked into `public/pcaps/`, hashed in `public/pcaps/manifest.json`, and exported into `src/data/sample-packets.json` for browser filter sandboxes.

---

## 2. Environment & Local Toolchain Audit (Verified 2026-11-24)

### 2.1 Workspace State
- **Path:** `/home/fitz/Networking101`
- **Git Branch:** `main` at commit `de1797a` (`Initial commit`), clean working tree.
- **Existing Files:** Only `README.md` (`# Networking101` / `Intro to networking class`) and this `plan.md`.
- **Host OS / Kernel:** Ubuntu 26.04.1 LTS (`resolute`), `x86_64` on WSL2 (`6.18.58.1-microsoft-standard-WSL2`).

### 2.2 Installed Tools (Verified Available)
| Tool | Version / Status | Path |
| :--- | :--- | :--- |
| `python3` | `3.14.4` | `/usr/bin/python3` |
| `pip` / `pip3` | `25.1.1` | `/usr/bin/pip3` |
| `python3-venv` | `3.14.3-0ubuntu2` | `python3 -m venv` |
| `git` | `2.53.0` | `/usr/bin/git` |
| `curl`, `wget`, `tar`, `unzip` | Installed | `/usr/bin/*` |
| `apt-get`, `sudo`, `dpkg` | Installed | `/usr/bin/*` |

### 2.3 Missing Tools & Required Installation Strategy
Checked via `which`, `/usr/sbin`, `/sbin`, `~/.nvm`, `~/.fnm`, `~/.local/bin`, `/opt`, and `dpkg -l`:

| Missing Dependency | Why Needed | Installation Strategy & Version Pin |
| :--- | :--- | :--- |
| **`node` / `npm` / `npx`** | Astro v6 + Starlight build, TypeScript, Vitest, ESLint, Prettier | Astro requires **Node.js `>= 22.12.0`** (even-numbered LTS only: Node 22 LTS or 24 LTS; Node 18/20 are EOL and odd versions are unsupported). Install via `nvm` (`nvm install 22 && nvm use 22`) or NodeSource/Ubuntu package, and pin in `.nvmrc`. |
| **`scapy` & `pytest`** | Deterministic `.pcap` generation and Python test harness | Ubuntu 26.04 enforces PEP 668 (`EXTERNALLY-MANAGED`). Create a local `.venv`: `python3 -m venv .venv && .venv/bin/pip install "scapy>=2.8.0" pytest`. **Scapy `>= 2.8.0`** is required for Python 3.14 compatibility. |
| **`tshark` & `tcpdump`** (`wireshark-common` / `capinfos`) | Empirical `.pcap` dissection, Wireshark display filter validation, and BPF filter verification | Install via `DEBIAN_FRONTEND=noninteractive sudo apt-get update && DEBIAN_FRONTEND=noninteractive sudo apt-get install -y tshark tcpdump`. **Debconf Caveat:** `wireshark-common` prompts interactively for non-root live-capture (`dumpcap`) permissions unless `DEBIAN_FRONTEND=noninteractive` is set. Offline `.pcap` reading requires no setuid `dumpcap`. |
| **Web Dev/Lint Tools** | `@astrojs/check`, `typescript`, `vitest`, `eslint`, `prettier` | Install locally inside `package.json` `devDependencies` (not globally). |
| **Headless Browser** (`chromium` / `playwright`) | Optional live-DOM smoke tests | Not installed. Core widget logic is unit-tested in pure TypeScript via **Vitest** so CI/sandbox verification never deadlocks if browser system libraries are absent. Install optionally via `npx playwright install chromium`. |

### 2.4 WSL Sandbox Install Authorization & Guardrails
1. **Authorized Installation & Execution:** The user confirmed this environment is a **WSL sandbox** and explicitly authorized installing all required dependencies (`Node.js >= 22.12 LTS`, `.venv` with `scapy>=2.8.0` and `pytest`, `tshark`, `tcpdump`, `npm` `devDependencies`, and Playwright/Chromium if needed) and executing commands directly to empirically verify all captures, filters, math, and builds.
2. **Hard Stop Rule on Unexpected Blocks:** If any install or verification command hits an unexpected privilege or network boundary, **stop and report the exact failing command and error** rather than fabricating outputs, guessing packet dissections, or skipping verification gates.
3. **Clean Git Hygiene:** Create `.gitignore` in Milestone 0 (`node_modules/`, `dist/`, `.astro/`, `.venv/`, `__pycache__/`, `.pytest_cache/`, `.DS_Store`) so virtualenvs and build artifacts are never committed.

---

## 3. Audience, Pedagogy & 3-Tier Challenge Progression

### 3.1 Target Audience & Technical Tone
- **Audience Profile:** College graduates or upper-division undergraduates holding (or completing) a technical/STEM degree who are already comfortable with binary/hex arithmetic, bitmasks, finite state machines, OS processes/sockets, CLI tools, and reading technical specifications, **but have never taken a dedicated networking course**.
- **Pedagogical Approach:** Engineering-first, technically rigorous explanations without fluffy analogies:
  - Frame encapsulation as nested structs/headers with explicit byte offsets and network byte order (big-endian).
  - Frame CIDR and subnetting as 32-bit bitwise `AND`/`OR` masking and longest-prefix match.
  - Frame TCP as a finite state machine (`CLOSED` → `SYN_SENT` / `SYN_RECEIVED` → `ESTABLISHED` → `FIN_WAIT`/`TIME_WAIT`) paired with sliding-window arithmetic.
  - Explain protocols via real wire exchanges, Mermaid sequence/topology diagrams, worked math/byte examples, and live `tshark`/`tcpdump` inspection.

### 3.2 Mandatory 3-Tier Challenge Progression (Every Module `lab.mdx`)
Every module lab must include structured exercises spanning three difficulty tiers so beginners build fundamentals while experienced learners hit genuine depth:

| Tier | Label | Target Learner | Design Requirements |
| :--- | :--- | :--- | :--- |
| **Tier 1** | **Core Foundations (Guided)** | First-time networking learners | Step-by-step commands, direct packet-header lookup, baseline CIDR/TCP arithmetic, and explicit filter construction with guided checkpoints. |
| **Tier 2** | **Applied Analysis (Independent)** | Comfortable with module basics | Multi-step diagnostics, cross-packet flow correlation, custom BPF/display filter writing, and routing/ACL reasoning using collapsible progressive hints (no inline solution spoilers). |
| **Tier 3** | **Advanced / Deep-Dive Challenges (Stretch)** | Prior networking experience / strong STEM learners | Subtle edge cases and production realities: e.g., IPv4 fragmentation + 802.1Q/tunnel MTU overhead (M1); VLSM + RFC 3021 `/31` + route summarization + TCP retransmission/SYN-backlog trade-offs (M2); TLS record/handshake dissection & DHCP/DNS failure modes (M3); statistical baseline anomaly thresholds (M4); native VLAN mismatch, STP root election tie-breakers & ACL rule-ordering shadow bugs (M5); stealth FIN/Xmas scans & jittered low-and-slow C2/DNS-tunnel detection (M6); multi-stage incident timeline correlation with minimal non-disruptive containment rules (M7). |

### 3.3 Dedicated Instructor Resources (`src/content/docs/instructor/`)
Include a full, well-organized Instructor Portal section in Starlight alongside the student modules:
- **`src/content/docs/instructor/index.mdx`:** Master Instructor Handbook covering course pacing (1-week bootcamp vs. 7-week seminar), WSL lab setup & troubleshooting, live classroom demo scripts, grading rubric across Tiers 1–3, and common misconceptions among CS/STEM newcomers (e.g., conflating MAC vs IP scope, assuming TCP `ACK` acknowledges packets instead of byte streams, confusing wildcard masks vs CIDR).
- **`src/content/docs/instructor/m01-guide.mdx` – `m07-guide.mdx`:** One dedicated guide per module containing:
  - Teaching notes, key emphasis points, and anticipated deep technical Q&A (with RFC citations).
  - Complete step-by-step walkthroughs, exact `tshark`/`tcpdump` commands, verified CLI outputs, exact packet frame numbers, and full answer keys for **all Tier 1, Tier 2, and Tier 3 challenges**.
  - Common student mistakes and follow-up discussion prompts.
- **Spoiler Separation:** Student `lab.mdx` pages provide problem statements and progressive collapsible `<details>` hints only for Tiers 2–3, with a clear link directing instructors to `/instructor/m0X-guide/` for complete walkthroughs and answer keys.

---

## 4. Architecture & Key Design Decisions

### 4.1 Course Portal (Astro + Starlight)
- **Content Layer API:** Configure `src/content.config.ts` using `docsLoader()` and `docsSchema()` from `@astrojs/starlight/loaders` and `@astrojs/starlight/schema`.
- **Navigation & Search:** Explicit ordered sidebar grouping in `astro.config.mjs` (Getting Started, Modules 1–7, Lab Downloads, Reference, Instructor Guides), built-in Pagefind static search, expressive code blocks, and Starlight components (`Aside`, `Steps`, `Tabs`, `TabItem`, `Card`, `CardGrid`, `Badge`).
- **Styling:** `src/styles/custom.css` extends Starlight CSS custom properties (`--sl-color-*`) so all widgets and diagrams inherit theme tokens cleanly in both light and dark modes with WCAG AA contrast.

### 4.2 Interactive Browser Widgets (Pure TS Logic + Lightweight Astro Islands)
Avoid heavy SPA frameworks. Put all protocol/math/parsing logic in pure TypeScript modules under `src/lib/networking/*.ts` (100% unit-testable with Vitest) and mount lightweight interactive UIs via vanilla TypeScript `<script>` modules inside `src/components/widgets/*.astro`:

1. **`PacketExplorer.astro`** (`src/lib/networking/packetSpecs.ts`) — *Modules 1 & 2*
   - Interactive L2 Ethernet II, L3 IPv4, L4 TCP/UDP/ICMP, and ARP header explorer.
   - Displays exact byte offsets, bit widths, hex/binary representations, encapsulation stack toggle, and interactive bit toggles for IPv4 `DF`/`MF` flags and TCP `SYN`/`ACK`/`FIN`/`RST`/`PSH`/`URG` flags.
2. **`SubnetCalculator.astro`** (`src/lib/networking/subnetting.ts`) — *Module 2*
   - IPv4/CIDR calculator and graded practice mode (Tier 1–3 presets including VLSM & `/31` point-to-point).
   - Computes network address, broadcast address, first/last usable host, usable host count, subnet mask, wildcard mask, 32-bit binary network/host boundary highlight, RFC 3021 `/31` and `/32` edge cases, and RFC 1918 / RFC 5737 / `169.254.0.0/16` / `127.0.0.0/8` range classification.
3. **`TcpHandshakeWalkthrough.astro`** (`src/lib/networking/tcpStateMachine.ts`) — *Modules 2 & 3*
   - Interactive step-by-step state machine covering TCP 3-way handshake (`SYN` → `SYN-ACK` → `ACK`), payload transfer with live `SEQ`/`ACK` + payload length arithmetic, graceful 4-way `FIN` teardown, `RST` abort, and half-open `SYN_RECEIVED` flood contrast.
   - Includes a tab for well-known port/protocol flows (ARP, DHCP 67/68, DNS 53, ICMP, HTTP 80, HTTPS/TLS 443, SSH 22, NTP 123).
4. **`FilterSandbox.astro`** (`src/lib/networking/filterEngine.ts` + `src/data/sample-packets.json`) — *Modules 4, 6 & 7*
   - Dual-mode **BPF capture filter** (`tcpdump`-style) and **Wireshark/tshark display filter** sandbox operating on real packet JSON records exported from the verified `.pcap` captures.
   - Features tiered triage challenges, live matched-packet count, row highlighting, packet detail inspector, and actionable syntax error hints (including warnings when users mix BPF and display-filter syntax).
5. **`KnowledgeCheck.astro`** (`src/components/KnowledgeCheck.astro`) — *Modules 1–7*
   - Accessible, keyboard-navigable multiple-choice / scenario review widget embedded at the end of each module with immediate per-option rationale feedback.

### 4.3 Deterministic `.pcap` Lab Pipeline (`scapy` + `tshark`)
- **Canonical Storage:** `public/pcaps/<module-dir>/<capture-name>.pcap` — served directly by Astro as static `/pcaps/<module-dir>/<capture-name>.pcap` downloads and read directly by `scapy`/`tshark`/`tcpdump` with zero duplicate binary files.
- **Determinism Rules (`labs/common.py`):**
  - Fixed PRNG seed (`random.seed(42)`).
  - Fixed base epoch (`BASE_EPOCH = 1768478400.0`, `2026-01-15T12:00:00Z`) with explicit deterministic inter-packet `pkt.time` deltas.
  - Explicit MAC addresses, IP IDs, TCP initial sequence numbers (`ISN`), and ephemeral source ports (never unseeded `RandShort()`/`RandInt()`).
  - Omit or delete checksum fields (`del pkt[IP].chksum`, `del pkt[TCP].chksum`, etc.) before `wrpcap` so Scapy computes RFC-valid checksums deterministically on serialization.
- **Addressing & Domain Hygiene:**
  - Internal VLANs (RFC 1918): `10.10.10.0/24` (VLAN 10 Users), `10.10.20.0/24` (VLAN 20 Servers), `10.10.99.0/24` (VLAN 99 Management).
  - External IPs (RFC 5737): `192.0.2.0/24` (`TEST-NET-1`), `198.51.100.0/24` (`TEST-NET-2`), `203.0.113.0/24` (`TEST-NET-3`).
  - IPv6 Documentation Prefix (RFC 3849): `2001:db8::/32`.
  - MACs: Locally administered unicast (`02:00:10:...`) and RFC 7042 documentation MACs (`00:00:5e:00:53:xx`).
  - Domains (RFC 2606 / RFC 6761): `*.example.com`, `*.example.net`, `*.lab.internal`.
- **Single Source of Truth Exports:** `labs/generate_all.py` writes `public/pcaps/manifest.json` (path, packet count, SHA-256 hash, protocols, summary) and `src/data/sample-packets.json` (parsed packet records for `FilterSandbox.astro`).

### 4.4 Clone-to-Course Setup Walkthrough (`README.md` + `getting-started/setup.mdx`)
Both root `README.md` (for anyone who just ran `git clone`) and `src/content/docs/getting-started/setup.mdx` (using Starlight `<Steps>` and OS `<Tabs>`) must provide a complete, copy-pasteable setup guide so learners and instructors can get running cleanly from a fresh clone:
- **OS-Specific Prerequisites (`Node.js >= 22.12` LTS, `Python 3` + `venv`, `Wireshark` / `tshark` / `tcpdump`):**
  - **Ubuntu / Debian / WSL2:** `nvm` (or NodeSource) for Node 22 LTS, `python3-venv`, and `DEBIAN_FRONTEND=noninteractive sudo apt-get install -y tshark tcpdump` (explaining offline `.pcap` reading needs no setuid `dumpcap`).
  - **macOS (Homebrew):** `brew install node@22 python wireshark` (or Wireshark desktop + CLI `tshark`) and built-in/Homebrew `tcpdump`.
  - **Windows (Native + WSL2):** Recommending WSL2 Ubuntu for `tshark`/`tcpdump`/`scapy` CLI parity alongside native Windows Wireshark GUI + Node 22 LTS, noting WSL2 `localhost:4321` browser forwarding.
- **Two Explicit Setup Tracks:**
  - **Student Track (Take the Course & Run `.pcap` Labs):** `git clone` → `npm install` → `npm run dev` (open `http://localhost:4321`) → open pre-generated captures under `public/pcaps/` directly in Wireshark, `tshark`, or `tcpdump` (no Python/Scapy setup required unless regenerating captures).
  - **Instructor / Developer Track (Regenerate Captures, Build & Run Verification Gates):** `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt` → `.venv/bin/python labs/generate_all.py` → `verify_pcaps.py`, `verify_lesson_claims.py`, `pytest`, `vitest`, and `npm run build`.
- **"Verify Your Setup" Smoke Check & Troubleshooting:**
  - Copy-pasteable verification block: `node -v`, `tshark -v`, `tshark -r public/pcaps/m01-packets/m01-ethernet-framing-mtu.pcap -c 5`, and `npm run dev`.
  - Troubleshooting callouts for PEP 668 (`EXTERNALLY-MANAGED` → use `.venv`), `wireshark-common` debconf prompt, Node `< 22.12` mismatch, and WSL2 `localhost` port access.

---

## 5. Repository Layout (Exact Paths)

```text
/home/fitz/Networking101/
├── .gitignore
├── .nvmrc                              # 22
├── .prettierrc
├── astro.config.mjs                    # Starlight config, sidebar, site metadata
├── eslint.config.mjs
├── package.json
├── plan.md                             # This plan
├── README.md                           # Setup, build, and lab regeneration docs
├── requirements.txt                    # scapy>=2.8.0, pytest
├── tsconfig.json
├── vitest.config.ts
├── labs/
│   ├── __init__.py
│   ├── common.py                       # Deterministic clock, addressing, frame helpers
│   ├── generate_all.py                 # Generates all 13 PCAPs + manifest.json + sample-packets.json
│   ├── pcap_expectations.py            # Declarative per-PCAP assertions (counts, fields, filters)
│   ├── verify_pcaps.py                 # Dual scapy + tshark + tcpdump verification runner
│   ├── verify_lesson_claims.py         # Anti-hallucination runner checking cited CLI outputs/counts
│   ├── assertions/                     # Per-module claimed CLI/frame/count assertions
│   │   ├── m01.json
│   │   ├── m02.json
│   │   ├── m03.json
│   │   ├── m04.json
│   │   ├── m05.json
│   │   ├── m06.json
│   │   └── m07.json
│   ├── generators/
│   │   ├── __init__.py
│   │   ├── m01_framing.py
│   │   ├── m02_ip_tcp_udp.py
│   │   ├── m03_protocols.py
│   │   ├── m04_baseline.py
│   │   ├── m05_routers_switches.py
│   │   ├── m06_abnormal.py
│   │   └── m07_remediation.py
│   └── tests/
│       └── test_pcaps.py               # pytest suite wrapping verify_pcaps, verify_lesson_claims & determinism
├── public/
│   └── pcaps/
│       ├── manifest.json
│       ├── m01-packets/
│       │   └── m01-ethernet-framing-mtu.pcap
│       ├── m02-ip-tcp-udp/
│       │   ├── m02-tcp-handshake-teardown.pcap
│       │   └── m02-udp-vs-tcp-ttl.pcap
│       ├── m03-protocols/
│       │   ├── m03-arp-dhcp-dns-icmp.pcap
│       │   └── m03-http-tls-ssh-ntp.pcap
│       ├── m04-baseline/
│       │   └── m04-baseline-normal-lan.pcap
│       ├── m05-routers-switches/
│       │   └── m05-vlan-trunk-intervlan.pcap
│       ├── m06-abnormal/
│       │   ├── m06-port-scans.pcap
│       │   ├── m06-arp-spoofing.pcap
│       │   ├── m06-icmp-syn-floods.pcap
│       │   └── m06-dns-tunneling-beaconing.pcap
│       └── m07-remediation/
│           ├── m07-incident-triage-mixed.pcap
│           └── m07-post-remediation-verify.pcap
├── scripts/
│   └── verify_site.mjs                 # Checks 0 .pptx, internal links, PCAP assets, widgets
└── src/
    ├── content.config.ts               # docsLoader() + docsSchema()
    ├── styles/
    │   └── custom.css
    ├── data/
    │   └── sample-packets.json         # Exported from verified captures for FilterSandbox
    ├── components/
    │   ├── KnowledgeCheck.astro
    │   └── widgets/
    │       ├── PacketExplorer.astro
    │       ├── SubnetCalculator.astro
    │       ├── TcpHandshakeWalkthrough.astro
    │       └── FilterSandbox.astro
    ├── lib/
    │   └── networking/
    │       ├── packetSpecs.ts
    │       ├── subnetting.ts
    │       ├── tcpStateMachine.ts
    │       ├── filterEngine.ts
    │       └── __tests__/
    │           ├── packetSpecs.test.ts
    │           ├── subnetting.test.ts
    │           ├── tcpStateMachine.test.ts
    │           ├── filterEngine.test.ts
    │           └── lessonExamples.test.ts  # Verifies every worked math/CIDR/SEQ/MTU example in lessons
    └── content/
        └── docs/
            ├── index.mdx
            ├── getting-started/
            │   └── setup.mdx
            ├── labs/
            │   └── index.mdx
            ├── reference/
            │   ├── glossary.mdx
            │   └── cheatsheet.mdx
            ├── instructor/
            │   ├── index.mdx           # Instructor handbook, pacing, rubric, misconceptions
            │   ├── m01-guide.mdx       # Full Tier 1-3 walkthroughs, verified outputs & answer keys
            │   ├── m02-guide.mdx
            │   ├── m03-guide.mdx
            │   ├── m04-guide.mdx
            │   ├── m05-guide.mdx
            │   ├── m06-guide.mdx
            │   └── m07-guide.mdx
            └── modules/
                ├── 01-packets-and-framing/
                │   ├── index.mdx
                │   ├── encapsulation-and-headers.mdx
                │   ├── ethernet-mac-and-mtu.mdx
                │   └── lab.mdx
                ├── 02-ip-tcp-and-udp/
                │   ├── index.mdx
                │   ├── ipv4-ipv6-and-subnetting.mdx
                │   ├── tcp-handshake-and-state.mdx
                │   ├── udp-and-transport-comparison.mdx
                │   └── lab.mdx
                ├── 03-common-network-protocols/
                │   ├── index.mdx
                │   ├── arp-dhcp-dns-icmp.mdx
                │   ├── http-tls-ssh-ntp.mdx
                │   └── lab.mdx
                ├── 04-baseline-normal-traffic/
                │   ├── index.mdx
                │   ├── reading-normal-baselines.mdx
                │   └── lab.mdx
                ├── 05-configuring-routers-and-switches/
                │   ├── index.mdx
                │   ├── vlans-trunks-and-stp.mdx
                │   ├── routing-intervlan-and-acls.mdx
                │   └── lab.mdx
                ├── 06-abnormal-and-malicious-traffic/
                │   ├── index.mdx
                │   ├── recon-and-l2-attacks.mdx
                │   ├── floods-dns-tunneling-beaconing.mdx
                │   └── lab.mdx
                └── 07-detecting-and-remediating-bad-traffic/
                    ├── index.mdx
                    ├── bpf-and-display-filters.mdx
                    ├── triage-containment-remediation.mdx
                    └── lab.mdx
```

---

## 6. Seven-Module Curriculum & Authoritative Source Matrix

| Module | Lessons, Labs & Instructor Guide | Core Concepts & Tier 1–3 Challenge Scope | Widgets & PCAP Labs | Authoritative Sources to Verify |
| :--- | :--- | :--- | :--- | :--- |
| **1. What Is a Packet & Framing** | `index.mdx`, `encapsulation-and-headers.mdx`, `ethernet-mac-and-mtu.mdx`, `lab.mdx`, `instructor/m01-guide.mdx` | OSI/TCP-IP encapsulation & decapsulation; Ethernet II framing (preamble/SFD, MACs, EtherType `0x0800`/`0x0806`/`0x86DD`, FCS); unicast/broadcast/multicast MACs; 1500-byte MTU, IPv4 fragmentation (`ID`, `DF`, `MF`, fragment offset in 8-byte units). <br/>*Tier 3 stretch:* calculating exact fragmentation offsets across 802.1Q/encapsulation MTU reduction & identifying DF=1 drops. | `PacketExplorer.astro`, `KnowledgeCheck.astro` <br/> `m01-ethernet-framing-mtu.pcap` | IEEE 802.3, RFC 894 (IP over Ethernet), RFC 791 (§3.1–3.2 IPv4 header & fragmentation), RFC 1191 (Path MTU Discovery) |
| **2. IP, TCP, and UDP** | `index.mdx`, `ipv4-ipv6-and-subnetting.mdx`, `tcp-handshake-and-state.mdx`, `udp-and-transport-comparison.mdx`, `lab.mdx`, `instructor/m02-guide.mdx` | IPv4 vs IPv6 headers, CIDR/subnetting, `/31`/`/32` edge cases, TTL/Hop Limit decrementing; TCP 3-way handshake (`SYN`, `SYN-ACK`, `ACK`), `SEQ`/`ACK` tracking, flags (`FIN`, `RST`, `PSH`, `URG`), window/flow control & congestion control (slow start, AIMD); connectionless UDP. <br/>*Tier 3 stretch:* VLSM allocation without overlap, RFC 3021 `/31` links, route summarization, and TCP byte-stream `SEQ`/`ACK` + retransmission analysis. | `SubnetCalculator.astro`, `TcpHandshakeWalkthrough.astro`, `PacketExplorer.astro`, `KnowledgeCheck.astro` <br/> `m02-tcp-handshake-teardown.pcap`, `m02-udp-vs-tcp-ttl.pcap` | RFC 791, RFC 8200 (IPv6), RFC 4632 (CIDR), RFC 3021 (`/31`), RFC 1918, RFC 5737, RFC 9293 (TCP, obsoletes RFC 793), RFC 5681 (TCP Congestion Control), RFC 768 (UDP) |
| **3. Common Network Protocols** | `index.mdx`, `arp-dhcp-dns-icmp.mdx`, `http-tls-ssh-ntp.mdx`, `lab.mdx`, `instructor/m03-guide.mdx` | ARP request/reply; DHCP DORA (UDP 67/68); DNS query/response (UDP/TCP 53, A/AAAA/NXDOMAIN); ICMP Echo & Time Exceeded/Unreachable; HTTP/1.1 vs HTTPS & TLS 1.2/1.3 handshake (`ClientHello`, `ServerHello`, certificates, encrypted app data); SSH (TCP 22); NTP (UDP 123). <br/>*Tier 3 stretch:* correlating a full cold-start connection sequence (ARP → DHCP → DNS → TCP → TLS) and diagnosing failed DNS/ICMP unreachable chains. | `TcpHandshakeWalkthrough.astro` (protocol port explorer), `KnowledgeCheck.astro` <br/> `m03-arp-dhcp-dns-icmp.pcap`, `m03-http-tls-ssh-ntp.pcap` | RFC 826 (ARP), RFC 2131 (DHCP), RFC 1035 (DNS), RFC 792 & RFC 4443 (ICMPv4/v6), RFC 9110 & RFC 9112 (HTTP), RFC 8446 (TLS 1.3), RFC 4251–4253 (SSH), RFC 5905 (NTPv4) |
| **4. Baseline Normal Traffic** | `index.mdx`, `reading-normal-baselines.mdx`, `lab.mdx`, `instructor/m04-guide.mdx` | Characterizing healthy LAN traffic across packet timing/cadence, expected port pairings, flow symmetry (bytes in vs out, handshake completion ratios), DNS success-to-NXDOMAIN ratios, periodic NTP/ARP chatter, and building a baseline profile. <br/>*Tier 3 stretch:* deriving quantitative `tshark -z` baseline thresholds (PPS, SYN/SYN-ACK ratio, unique dst ports/host) that avoid false positives on bursty legitimate flows. | `FilterSandbox.astro`, `KnowledgeCheck.astro` <br/> `m04-baseline-normal-lan.pcap` | Wireshark `tshark -z io,phs` / `conv,tcp` / `endpoints` CLI docs; RFC 5101/7011 concepts (flow telemetry framing) |
| **5. Configuring Routers and Switches** | `index.mdx`, `vlans-trunks-and-stp.mdx`, `routing-intervlan-and-acls.mdx`, `lab.mdx`, `instructor/m05-guide.mdx` | 802.1Q VLAN tagging (`EtherType 0x8100`, VID, PCP), access vs trunk ports, native VLAN pitfalls; STP/RSTP loop avoidance (root bridge, port roles/states, BPDUs); static routing & longest-prefix match; router-on-a-stick vs SVI inter-VLAN routing; stateless ACLs (top-down first-match, implicit deny) & verifying state via **Vendor-Neutral**, **Cisco IOS-style**, and **Linux (`iproute2` + `nftables`)** tabs. <br/>*Tier 3 stretch:* diagnosing shadowed ACL rules, asymmetric return-path routing, and native-VLAN mismatches from tagged/untagged wire evidence. | `KnowledgeCheck.astro` <br/> `m05-vlan-trunk-intervlan.pcap` | IEEE 802.1Q, IEEE 802.1D / 802.1w (STP/RSTP), Cisco IOS / Linux `iproute2` (`ip link`, `bridge vlan`, `ip route`) & `nftables` docs |
| **6. Abnormal and Malicious Traffic** | `index.mdx`, `recon-and-l2-attacks.mdx`, `floods-dns-tunneling-beaconing.mdx`, `lab.mdx`, `instructor/m06-guide.mdx` | Port scans (SYN half-open, FIN, Xmas `FIN+PSH+URG`, UDP scans + ICMP Type 3 Code 3); ARP spoofing/gratuitous ARP poisoning; ICMP anomalies/floods; TCP SYN floods; DNS tunneling (high-entropy subdomains, oversized TXT/CNAME, high NXDOMAIN volume); cleartext credentials & C2 beaconing indicators. <br/>*Tier 3 stretch:* separating low-and-slow jittered beacons and stealth FIN/Xmas probes from noisy baseline traffic using multi-field `tshark` statistical pivots. | `FilterSandbox.astro`, `KnowledgeCheck.astro` <br/> `m06-port-scans.pcap`, `m06-arp-spoofing.pcap`, `m06-icmp-syn-floods.pcap`, `m06-dns-tunneling-beaconing.pcap` | RFC 9293 (unexpected flag handling), RFC 826 / RFC 5227 (ARP conflict/ACD), RFC 4987 (TCP SYN Flooding), RFC 792, MITRE ATT&CK / Wireshark protocol field specs |
| **7. Detecting and Remediating Bad Traffic** | `index.mdx`, `bpf-and-display-filters.mdx`, `triage-containment-remediation.mdx`, `lab.mdx`, `instructor/m07-guide.mdx` | Writing accurate BPF capture filters (`tcpdump`) vs Wireshark/`tshark` display filters; structured incident triage workflow (scope → isolate → analyze → correlate); host/port containment; crafting ingress/egress ACLs and `nftables` rules; post-remediation verification capture. <br/>*Tier 3 stretch:* reconstructing a multi-host incident timeline in `m07-incident-triage-mixed.pcap`, authoring minimal least-privilege `nftables` + IOS ACL rules that block attacker C2/scans without breaking legitimate VLAN 20 services, and proving remediation in `m07-post-remediation-verify.pcap`. | `FilterSandbox.astro`, `KnowledgeCheck.astro` <br/> `m07-incident-triage-mixed.pcap`, `m07-post-remediation-verify.pcap` | `pcap-filter(7)` manpage, Wireshark Display Filter Reference (`wireshark-filter(4)`), `tshark(1)`, `nftables` docs |

---

## 7. Accuracy, Grounding & Anti-Hallucination Verification Gates (Mandatory)

Zero wrong or hallucinated protocol details, math, CLI commands, or packet references may ship. Every milestone and module must pass all four gates:

1. **Gate A — Authoritative Spec & CLI Grounding:**
   - Verify every header byte offset, bit width, EtherType, IP protocol number, TCP flag bitmask, ICMP type/code, well-known port, Wireshark display filter field name, and BPF primitive against authoritative RFCs / IANA registries / Wireshark docs / `pcap-filter(7)` before marking any module done; cite RFCs in every module.
   - Verify Linux `iproute2`, `nftables`, `tshark`, and `tcpdump` syntax against the installed WSL binaries/manpages. Clearly label illustrative Cisco IOS configuration blocks with explicit platform/version caveats (e.g., wildcard masks vs. CIDR; legacy `switchport trunk encapsulation dot1q` vs. newer Catalyst defaults) and never fabricate live switch CLI output.
2. **Gate B — Automated `.pcap` Verification Harness (`verify_pcaps.py` + `pytest`):**
   - Run `.venv/bin/python labs/verify_pcaps.py` and `.venv/bin/pytest labs/tests/test_pcaps.py`.
   - Every `.pcap` is checked by **both** `scapy` (`rdpcap`/`PcapReader`) and `tshark` (`-r`, `-Y`, `-T fields`), plus `tcpdump -nr` for BPF filters:
     - Exact total packet count and link-layer encapsulation (`DLT_EN10MB`).
     - Monotonic deterministic timestamps and RFC-valid IPv4/TCP/UDP/ICMP checksums.
     - Required protocol layers (genuine `tshark` TLS dissection on `m03-http-tls-ssh-ntp.pcap`, 802.1Q VLAN tags on `m05-vlan-trunk-intervlan.pcap`, ARP conflict pairs on `m06-arp-spoofing.pcap`).
     - Determinism check: regenerating captures twice yields identical SHA-256 checksums for every `.pcap`.
3. **Gate C — Anti-Hallucination Lesson & Instructor Claim Verification (`verify_lesson_claims.py` + `lessonExamples.test.ts`):**
   - **Packet & CLI Claim Runner (`labs/assertions/m01.json`–`m07.json` + `labs/verify_lesson_claims.py`):**
     - Every `tshark -Y` expression, `tcpdump` BPF filter, packet frame number, match count, and extracted IP/MAC/port/flag/VLAN/DNS answer cited in **both** student `lab.mdx` and `instructor/m0X-guide.mdx` is recorded in `labs/assertions/m0X.json` and executed directly against the `.pcap` in `public/pcaps/`. Any mismatch between claimed text and live `tshark`/`tcpdump`/`scapy` output fails the build gate.
   - **Computable Math Cross-Check (`src/lib/networking/__tests__/lessonExamples.test.ts`):**
     - Every worked CIDR/subnetting example, VLSM allocation, binary mask, host range, TCP `SEQ`/`ACK` sequence, and IPv4 fragmentation offset taught in Modules 1–2 and `instructor/m01-guide.mdx`–`m02-guide.mdx` is encoded as a Vitest assertion so arithmetic errors are caught automatically.
4. **Gate D — Web Build, Lint, Unit Tests & Integrity Audit:**
   - `npm run check` (`astro check && tsc --noEmit`) — 0 errors.
   - `npm run lint` (`eslint . && prettier --check .`) — 0 errors.
   - `npm run test` (`vitest run`) — 100% pass across all pure TS widget logic suites + `lessonExamples.test.ts`.
   - `npm run build` (`astro build`) — clean static build to `dist/`.
   - `node scripts/verify_site.mjs` — asserts 0 `.pptx` files anywhere in the repo, 0 broken internal links in `dist/`, every `/pcaps/*.pcap` download link resolves and matches `public/pcaps/manifest.json`, every interactive widget mounts on its target pages, and all 7 modules + 7 instructor guides are built and linked.

---

## 8. Phased Milestones (Ordered for `/goal`)

### Milestone 0 — Environment Bootstrap, Toolchain Verification & Project Scaffolding
- Install and verify prerequisites in the WSL sandbox:
  - Node.js `>= 22.12.0` (pin `.nvmrc`), verify `node -v` and `npm -v`.
  - `.venv` via `python3 -m venv .venv`, install `"scapy>=2.8.0"` and `pytest` (`requirements.txt`).
  - `DEBIAN_FRONTEND=noninteractive sudo apt-get update && DEBIAN_FRONTEND=noninteractive sudo apt-get install -y tshark tcpdump`.
- Create `.gitignore`, initialize Astro + Starlight (`@astrojs/starlight`, `astro`, `typescript`, `@astrojs/check`, `vitest`, `eslint`, `prettier`), configure `astro.config.mjs` (including sidebar entries for Modules 1–7, Labs, Reference, and Instructor Guides), `src/content.config.ts`, `tsconfig.json`, `vitest.config.ts`, `eslint.config.mjs`, `.prettierrc`, and `src/styles/custom.css`.
- Create `labs/` package skeleton (`labs/assertions/`, `labs/generators/`, `labs/tests/`) and `scripts/verify_site.mjs` skeleton.

### Milestone 1 — Deterministic PCAP Pipeline & Anti-Hallucination Harness Core
- Implement `labs/common.py`, `labs/generate_all.py`, `labs/pcap_expectations.py`, `labs/verify_pcaps.py`, `labs/verify_lesson_claims.py`, and `labs/tests/test_pcaps.py`.
- Implement `labs/generators/m01_framing.py` + `labs/assertions/m01.json` as a smoke capture (`m01-ethernet-framing-mtu.pcap`) and prove the full `generate_all.py` → `verify_pcaps.py` → `verify_lesson_claims.py` → `pytest` pipeline before scaling to Modules 2–7.
- Build `src/components/KnowledgeCheck.astro`, `src/content/docs/index.mdx`, `src/content/docs/getting-started/setup.mdx` (full OS-tabbed Student & Instructor/Dev clone-to-course setup walkthrough with smoke checks and troubleshooting), and `src/content/docs/instructor/index.mdx`.
- Verify `npm run check && npm run build`.

### Milestone 2 — Modules 1–4, Initial Widgets, Instructor Guides & Captures (`m01`–`m04`)
- Implement & verify generators and claim assertions (`labs/assertions/m01.json`–`m04.json`) for `m01`–`m04` (6 `.pcap` files total):
  - `m01-ethernet-framing-mtu.pcap`
  - `m02-tcp-handshake-teardown.pcap`, `m02-udp-vs-tcp-ttl.pcap`
  - `m03-arp-dhcp-dns-icmp.pcap`, `m03-http-tls-ssh-ntp.pcap` (verify `tshark` dissects TLS ClientHello/ServerHello cleanly)
  - `m04-baseline-normal-lan.pcap`
- Implement pure TS logic + Vitest unit tests + Astro widgets:
  - `src/lib/networking/packetSpecs.ts` + `PacketExplorer.astro`
  - `src/lib/networking/subnetting.ts` + `SubnetCalculator.astro`
  - `src/lib/networking/tcpStateMachine.ts` + `TcpHandshakeWalkthrough.astro`
  - `src/lib/networking/__tests__/lessonExamples.test.ts` (covering all worked math/CIDR/SEQ/MTU examples in Modules 1–2 and `m01`–`m02` instructor guides)
- Author full MDX lessons, Tier 1/2/3 labs, KnowledgeChecks, RFC references, and `instructor/m01-guide.mdx`–`m04-guide.mdx` for Modules 1–4.
- Run Gate B (`verify_pcaps.py` + `pytest`), Gate C (`verify_lesson_claims.py` + `lessonExamples.test.ts`), and Gate D (`check`, `lint`, `test`, `build`).

### Milestone 3 — Modules 5–7, `FilterSandbox`, Instructor Guides & Captures (`m05`–`m07`)
- Implement & verify generators and claim assertions (`labs/assertions/m05.json`–`m07.json`) for `m05`–`m07` (7 `.pcap` files total):
  - `m05-vlan-trunk-intervlan.pcap`
  - `m06-port-scans.pcap`, `m06-arp-spoofing.pcap`, `m06-icmp-syn-floods.pcap`, `m06-dns-tunneling-beaconing.pcap`
  - `m07-incident-triage-mixed.pcap`, `m07-post-remediation-verify.pcap`
- Export `src/data/sample-packets.json` from verified captures via `labs/generate_all.py`.
- Implement `src/lib/networking/filterEngine.ts` + Vitest tests (cross-checked against `tshark`/`tcpdump` outputs on identical packets) + `FilterSandbox.astro`.
- Author full MDX lessons, Tier 1/2/3 labs, KnowledgeChecks, RFC/manpage references, and `instructor/m05-guide.mdx`–`m07-guide.mdx` for Modules 5–7 (including Vendor-Neutral vs. Cisco IOS vs. Linux `iproute2`/`nftables` comparison tabs in Module 5 and complete triage/remediation runbook in Module 7).
- Run Gate B, Gate C, and Gate D.

### Milestone 4 — Lab Index, Reference Portal, Setup Guide & Cross-Link Polish
- Author `src/content/docs/labs/index.mdx` (cataloging all 13 `.pcap` downloads with packet counts, protocols, and SHA-256 hashes synced to `public/pcaps/manifest.json`).
- Author `src/content/docs/reference/glossary.mdx` and `src/content/docs/reference/cheatsheet.mdx` (port table, CIDR table, BPF vs. Wireshark display filter quick reference).
- Update root `README.md` with a complete clone-to-course setup walkthrough (prerequisites for Linux/WSL2, macOS, and Windows; Student quickstart vs. Instructor/Developer `.venv` + test + build steps; smoke-check commands; troubleshooting) aligned with `src/content/docs/getting-started/setup.mdx`.

### Milestone 5 — Final Anti-Hallucination Audit, Setup Smoke-Test, Determinism & End-to-End Verification
1. Delete generated `.pcap` files, run `.venv/bin/python labs/generate_all.py`, record SHA-256 hashes, run `generate_all.py` a second time, and assert 100% hash parity.
2. Run `.venv/bin/python labs/verify_pcaps.py`, `.venv/bin/python labs/verify_lesson_claims.py`, and `.venv/bin/pytest labs/tests/test_pcaps.py`.
3. Run `npm run check && npm run lint && npm run test && npm run build && node scripts/verify_site.mjs`.
4. Verify the clone-to-course setup walkthrough commands (including the `tshark -r public/pcaps/m01-packets/m01-ethernet-framing-mtu.pcap -c 5` smoke check and `npm run preview` / dev server launch) execute cleanly in this WSL environment.
5. Perform a final technical fact-check pass confirming every module and instructor guide matches RFCs, verified captures, and `lessonExamples.test.ts` assertions.
6. Confirm `git status` shows no untracked virtualenvs, caches, `dist/`, `node_modules/`, or `.pptx` files.

---

## 9. Definition of Done

### Per-Milestone Pass/Fail Criteria
- **M0:** `node -v` >= 22.12, `.venv/bin/python -c "import scapy"` >= 2.8.0, `tshark -v` and `tcpdump --version` succeed, `npm run build` renders starter Starlight site cleanly.
- **M1:** Smoke `.pcap` passes `verify_pcaps.py` + `verify_lesson_claims.py` + `pytest` and regenerates with identical SHA-256; `KnowledgeCheck.astro`, `getting-started/setup.mdx`, and `instructor/index.mdx` render and `npm run build` passes.
- **M2:** All 6 `.pcap` files for M01–M04 pass `verify_pcaps.py` + `verify_lesson_claims.py` + `pytest`; `packetSpecs`, `subnetting`, `tcpStateMachine`, and `lessonExamples` Vitest suites pass 100%; Modules 1–4 + `m01`–`m04` instructor guides build with 0 broken links.
- **M3:** All 7 `.pcap` files for M05–M07 pass `verify_pcaps.py` + `verify_lesson_claims.py` + `pytest`; `sample-packets.json` synced; `filterEngine` Vitest suite passes 100%; Modules 5–7 + `m05`–`m07` instructor guides build with 0 broken links.
- **M4:** `labs/index.mdx`, `reference/glossary.mdx`, `reference/cheatsheet.mdx`, and the full clone-to-course `README.md` setup walkthrough are complete; `verify_site.mjs` confirms every `manifest.json` capture is linked and downloadable.
- **M5:** Clean regeneration determinism confirmed; setup smoke-check commands verified; all Python (`verify_pcaps.py`, `verify_lesson_claims.py`, `pytest`) and JS (`check`, `lint`, `vitest`, `build`, `verify_site.mjs`) gates pass after the final edit.

### Per-Module Pass/Fail Criteria (Required for Every Module 1–7)
- [ ] Clear learning objectives and module roadmap in `index.mdx`, calibrated for technical-degree newcomers.
- [ ] Authoritative RFCs/specs verified and cited in lesson/reference footnotes.
- [ ] Every `.pcap` referenced in `lab.mdx` exists in `public/pcaps/`, passes `scapy` + `tshark` + `tcpdump` expectations in `labs/pcap_expectations.py`, and is linked cleanly.
- [ ] `lab.mdx` implements all three challenge tiers (**Tier 1 Core Foundations**, **Tier 2 Applied Analysis**, **Tier 3 Advanced/Stretch**) without spoiling Tier 2/3 solutions inline.
- [ ] `src/content/docs/instructor/m0X-guide.mdx` exists with teaching notes, exact verified commands/outputs, frame numbers, and full answer keys for Tiers 1–3.
- [ ] Every filter expression, packet number, match count, and worked math example in both `lab.mdx` and `instructor/m0X-guide.mdx` passes `labs/verify_lesson_claims.py` (`labs/assertions/m0X.json`) and/or `lessonExamples.test.ts`.
- [ ] Module includes its assigned interactive widget(s) and an accessible `KnowledgeCheck` review section.

### Global Release Gate
- `0` `.pptx` files anywhere in the repo.
- `13 / 13` `.pcap` captures passing dual `scapy` + `tshark` + BPF verification and deterministic SHA-256 re-generation.
- `7 / 7` student modules (with Tier 1–3 labs) + `7 / 7` instructor guides passing `labs/verify_lesson_claims.py` and `lessonExamples.test.ts`.
- Verified clone-to-course setup walkthrough in both `README.md` and `src/content/docs/getting-started/setup.mdx` covering Linux/WSL2, macOS, Windows, Student quickstart, Instructor/Dev setup, smoke checks, and troubleshooting.
- `100%` pass rate on `pytest`, `vitest`, `astro check`, `tsc --noEmit`, `eslint`, `prettier --check`, `astro build`, and `node scripts/verify_site.mjs`.

---

## 10. Parallelization Notes (For Sub-Agents or `/swarm`)

After **Milestone 1** establishes `labs/common.py`, `astro.config.mjs`, `src/content.config.ts`, `labs/verify_lesson_claims.py`, and `KnowledgeCheck.astro`, work splits cleanly across **disjoint file boundaries**:

| Track | Writable Paths (Exclusive) | Dependencies / Sync Gate |
| :--- | :--- | :--- |
| **Track A: Interactive Widgets & TS Logic** | `src/lib/networking/**`, `src/components/widgets/**` | `FilterSandbox.astro` reads `src/data/sample-packets.json` produced by Track B. |
| **Track B: PCAP Generators & Verification** | `labs/generators/**`, `labs/pcap_expectations.py`, `public/pcaps/**` | Runs `generate_all.py` & `verify_pcaps.py` first so Tracks A, C, and D use verified packet counts and `sample-packets.json`. |
| **Track C: Modules 1–4 + Instructor Guides 1–4** | `src/content/docs/modules/01-*` .. `04-*`, `src/content/docs/instructor/m01-guide.mdx` .. `m04-guide.mdx`, `labs/assertions/m01.json` .. `m04.json` | Consumes widget props from Track A and verified captures from Track B; keeps student labs, instructor keys, and claim assertions synchronized. |
| **Track D: Modules 5–7 + Instructor Guides 5–7** | `src/content/docs/modules/05-*` .. `07-*`, `src/content/docs/instructor/m05-guide.mdx` .. `m07-guide.mdx`, `labs/assertions/m05.json` .. `m07.json` | Consumes `FilterSandbox` props from Track A and verified captures from Track B; keeps student labs, instructor keys, and claim assertions synchronized. |
| **Track E: Reference, Instructor Handbook & Portal Docs** | `src/content/docs/reference/**`, `src/content/docs/labs/index.mdx`, `src/content/docs/getting-started/**`, `src/content/docs/instructor/index.mdx` | Consumes `public/pcaps/manifest.json` from Track B. |

- **Coordinator-Only Shared Files (Never edit in parallel):** `package.json`, `astro.config.mjs`, `src/content.config.ts`, `labs/generate_all.py`, `labs/verify_lesson_claims.py`, `src/data/sample-packets.json`, `scripts/verify_site.mjs`, `README.md`.

---

## 11. Known Pitfalls & Guardrails
1. **PEP 668 on Ubuntu 26.04:** Never run `pip install` against system Python; always use `.venv/bin/pip`.
2. **Interactive `wireshark-common` Prompt:** Always pass `DEBIAN_FRONTEND=noninteractive` to `apt-get install -y tshark tcpdump`.
3. **Scapy TLS Dissection:** Call `load_layer("tls")` or craft spec-compliant TLS ClientHello/ServerHello record+handshake bytes and assert `tshark -Y "tls.handshake.type == 1"` matches >= 1 packet (never leave TLS lessons with opaque TCP payload).
4. **BPF vs. Display Filter Confusion:** Keep `tcpdump` BPF expressions (`tcp[tcpflags] & tcp-syn != 0`) strictly separated from `tshark`/Wireshark display filters (`tcp.flags.syn == 1 && tcp.flags.ack == 0`), and verify both in `labs/verify_pcaps.py` and `labs/verify_lesson_claims.py`.
5. **Randomness & Timestamps in Scapy:** Never leave `pkt.time` unset or use unseeded `RandShort()`; deterministic SHA-256 regeneration is a mandatory gate.
6. **Preventing Answer-Key Drift:** Because student `lab.mdx` and `instructor/m0X-guide.mdx` live in the same module track and share `labs/assertions/m0X.json`, any `.pcap` regeneration immediately triggers `verify_lesson_claims.py` to catch stale frame numbers or packet counts.
