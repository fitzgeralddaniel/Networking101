# Networking101 — Fundamentals Course

> [!NOTE]
> **AI-Assisted Content & Review Notice:** This course—including its lessons, diagrams, labs, and interactive widgets—was created with AI assistance. While the sample `.pcap` captures and interactive checks are covered by automated tests, the written explanations and educational accuracy are still being reviewed and refined. If you spot an error or anything unclear, please open a GitHub issue.

A beginner-friendly, hands-on **Networking Fundamentals Course** built with **Astro + Starlight**, interactive browser widgets (including a built-in Wireshark-style packet viewer), dedicated **Instructor Guides**, and deterministic **Python (`scapy` + `tshark`)** `.pcap` labs.

> **Browse Online vs. Run Locally:** Read the interactive course and built-in Wireshark packet labs directly on **GitHub Pages** at https://fitzgeralddaniel.github.io/Networking101/, or clone the repo and run `npm install && npm run dev` to view everything locally at `http://localhost:4321/` and inspect `.pcap` files offline with `tshark`/`tcpdump`.

> **Strictly Web-Native:** No PowerPoint (`.pptx`) files are used anywhere in this repository. All lectures, SVG diagrams, three-tier labs, interactive widgets, and instructor walkthroughs live in the Starlight web portal.

---

## Course Architecture & Modules

| Module | Topic                               | Interactive Widgets                                                                 | PCAP Lab(s)                                                                                                    |
| :----- | :---------------------------------- | :---------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------- |
| **1**  | What Is a Packet & Framing          | `PacketExplorer`, `WiresharkViewer`, `KnowledgeCheck`                               | `m01-ethernet-framing-mtu.pcap`                                                                                |
| **2**  | IP, TCP, and UDP                    | `SubnetCalculator`, `TcpHandshakeWalkthrough`, `WiresharkViewer`, `KnowledgeCheck`  | `m02-tcp-handshake-teardown.pcap`, `m02-udp-vs-tcp-ttl.pcap`                                                   |
| **3**  | Common Network Protocols            | `WebRequestStepper`, `TcpHandshakeWalkthrough`, `WiresharkViewer`, `KnowledgeCheck` | `m03-arp-dhcp-dns-icmp.pcap`, `m03-http-tls-ssh-ntp.pcap`                                                      |
| **4**  | Baseline Normal Traffic             | `FilterSandbox`, `WiresharkViewer`, `KnowledgeCheck`                                | `m04-baseline-normal-lan.pcap`                                                                                 |
| **5**  | Configuring Routers & Switches      | `SwitchRouterSim`, `WiresharkViewer`, `KnowledgeCheck`                              | `m05-vlan-trunk-intervlan.pcap`                                                                                |
| **6**  | Abnormal & Malicious Traffic        | `FilterSandbox`, `WiresharkViewer`, `KnowledgeCheck`                                | `m06-port-scans.pcap`, `m06-arp-spoofing.pcap`, `m06-icmp-syn-floods.pcap`, `m06-dns-tunneling-beaconing.pcap` |
| **7**  | Detecting & Remediating Bad Traffic | `FilterSandbox`, `WiresharkViewer`, `KnowledgeCheck`                                | `m07-incident-triage-mixed.pcap`, `m07-post-remediation-verify.pcap`                                           |

Every module lab (`lab.mdx`) follows a **3-tier progression** (**Tier 1 Core Foundations**, **Tier 2 Applied Analysis** with progressive hints, and **Tier 3 Advanced/Stretch**), paired with dedicated instructor walkthroughs and verified answer keys under `/instructor/m01-guide/`–`/instructor/m07-guide/`.

---

## Prerequisites by Operating System

### Ubuntu / Debian / WSL2 (Recommended for CLI Labs)

> **Automated setup (Ubuntu / WSL2):** From the cloned repo root, you can run `bash scripts/setup.sh` to install prerequisites and `npm` dependencies automatically, or run the steps manually below.

```bash
# 1. Install tshark, tcpdump, and python3-venv
#    DEBIAN_FRONTEND=noninteractive skips the wireshark-common dumpcap prompt;
#    offline .pcap analysis does not require non-root live-capture privileges.
sudo apt-get update
DEBIAN_FRONTEND=noninteractive sudo apt-get install -y tshark tcpdump python3-venv

# 2. Install Node.js >= 22.12.0 (Node 22 LTS) if not already installed
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs
```

### macOS (Homebrew)

```bash
brew install node@22 python wireshark
# Optional Wireshark desktop GUI:
brew install --cask wireshark
```

### Windows (Native + WSL2)

For CLI packet labs (`tshark`, `tcpdump`, Python `scapy`), use **WSL2 (Ubuntu)** (`wsl --install -d Ubuntu` in elevated PowerShell) and follow the Ubuntu/WSL2 commands inside WSL. Running `npm run dev` in WSL2 forwards `http://localhost:4321` directly to your Windows browser. If using native Windows for the web UI only, install **Node.js 22 LTS** and **Wireshark** from their official installers.

---

## Quickstart: Student Track (Take the Course & Inspect Labs)

All **13 deterministic `.pcap` captures** are pre-generated in `public/pcaps/`, so students do not need Python/Scapy unless regenerating files:

```bash
# 1. Clone and enter the repository
git clone <your-repo-url> Networking101
cd Networking101

# 2. Install web dependencies and start the course portal
npm install
npm run dev
```

Open `http://localhost:4321` in your browser:

- Start at **Getting Started → Setup & Clone Walkthrough** (`/getting-started/setup/`).
- Download or inspect any capture under `public/pcaps/` (or from `/labs/` in the web UI):

```bash
tshark -r public/pcaps/m01-packets/m01-ethernet-framing-mtu.pcap -c 5
```

---

## Quickstart: Instructor & Developer Track (Regenerate PCAPs & Run Gates)

Ubuntu 24.04+/26.04+ enforces PEP 668 (`EXTERNALLY-MANAGED`), so install Python dependencies in a local `.venv`:

```bash
# 1. Create virtualenv and install Python dependencies (scapy + pytest)
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt

# 2. Regenerate all 13 deterministic PCAPs, public/pcaps/manifest.json, and src/data/sample-packets.json
.venv/bin/python labs/generate_all.py

# 3. Run PCAP, anti-hallucination claim, and Python determinism suites
.venv/bin/python labs/verify_pcaps.py
.venv/bin/python labs/verify_lesson_claims.py
.venv/bin/pytest labs/tests/test_pcaps.py

# 4. Run web typecheck, linting, Vitest unit/math suites, production build, and site audit
npm run check
npm run lint
npm run test
npm run build
npm run verify:site
```

Instructor handbook, pacing schedules, Tier 1–3 grading rubrics, and full module walkthroughs/answer keys live at `/instructor/` inside the running site (`src/content/docs/instructor/`).

---

## Verify Your Setup (Smoke Check)

Run these commands from the repository root to verify your environment:

```bash
node -v
tshark --version | head -n 1
tcpdump --version | head -n 1
tshark -r public/pcaps/m01-packets/m01-ethernet-framing-mtu.pcap -c 5
```

---

## Troubleshooting

- **PEP 668 (`externally-managed-environment`):** Always install Python tools inside `.venv` (`.venv/bin/pip install -r requirements.txt`) instead of passing `--break-system-packages`.
- **`wireshark-common` interactive prompt:** Choose **No** if prompted for non-superuser live capture (or use `DEBIAN_FRONTEND=noninteractive`). Offline `.pcap` inspection requires no setuid `dumpcap`.
- **Node version error (`>= 22.12.0`):** Astro 6 requires an even-numbered Node LTS release `>= 22.12.0`. Run `nvm use 22` (matching `.nvmrc`) or upgrade Node.
- **Sandbox / offline telemetry `ENOENT` on `.config/astro`:** Prefix Astro CLI commands with `ASTRO_TELEMETRY_DISABLED=1` if running in a locked-down filesystem sandbox.
- **WSL2 browser cannot reach `localhost:4321`:** Ensure the dev server is running inside WSL2 and retry `npm run dev -- --host` if localhost forwarding is disabled.
