#!/usr/bin/env bash
set -euo pipefail

# Networking101 idempotent setup helper for Ubuntu / Debian / WSL2.
# Usage:
#   ./scripts/setup.sh
#   ./scripts/setup.sh --install-node

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

INSTALL_NODE=false
for arg in "$@"; do
  case "$arg" in
    --install-node)
      INSTALL_NODE=true
      ;;
    -h|--help)
      echo "Usage: ./scripts/setup.sh [--install-node]"
      echo "  --install-node  Install Node.js 22 LTS via NodeSource if Node is missing or < 22.12"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

echo "==> Networking101 setup running from: $REPO_ROOT"

# 1. System packet tools
missing_pkgs=()
command -v tshark >/dev/null 2>&1 || missing_pkgs+=(tshark)
command -v tcpdump >/dev/null 2>&1 || missing_pkgs+=(tcpdump)
dpkg -s python3-venv >/dev/null 2>&1 || missing_pkgs+=(python3-venv)

if [ "${#missing_pkgs[@]}" -gt 0 ]; then
  echo "==> Installing missing packages: ${missing_pkgs[*]}"
  sudo apt-get update
  DEBIAN_FRONTEND=noninteractive sudo apt-get install -y "${missing_pkgs[@]}"
else
  echo "==> tshark, tcpdump, and python3-venv are already installed."
fi

# 2. Check Node.js >= 22.12.0
node_ok() {
  if ! command -v node >/dev/null 2>&1; then
    return 1
  fi
  local ver major minor
  ver="$(node -v | sed 's/^v//')"
  major="${ver%%.*}"
  minor="$(echo "$ver" | cut -d. -f2)"
  if [ "$major" -gt 22 ] || { [ "$major" -eq 22 ] && [ "$minor" -ge 12 ]; }; then
    return 0
  fi
  return 1
}

if ! node_ok; then
  if [ "$INSTALL_NODE" = true ]; then
    echo "==> Installing Node.js 22 LTS via NodeSource..."
    curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
    sudo apt-get install -y nodejs
  else
    echo ""
    echo "ERROR: Node.js >= 22.12.0 is required (found: $(node -v 2>/dev/null || echo 'not installed'))."
    echo "Re-run with './scripts/setup.sh --install-node' or install Node 22 LTS via nvm/NodeSource."
    exit 1
  fi
fi

echo "==> Node.js version: $(node -v)"

# 3. Install npm packages
echo "==> Installing site dependencies with npm install..."
echo "    (Tip: you can safely ignore any 'New major version of npm available' or audit banners.)"
npm install

# 4. Run smoke check
echo "==> Running smoke check..."
node -v
tshark --version | head -n 1
tcpdump --version | head -n 1
tshark -r public/pcaps/m01-packets/m01-ethernet-framing-mtu.pcap -c 5

echo ""
echo "Setup complete! Start the local course website with:"
echo "  npm run dev"
echo "Then open http://localhost:4321 in your browser (press Ctrl+C to stop)."
