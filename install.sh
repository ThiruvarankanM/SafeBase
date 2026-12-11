#!/usr/bin/env bash
set -e

REPO="ThiruvarankanM/SafeBase"
INSTALL_DIR="/usr/local/bin"
VERSION="${SAFEBASE_VERSION:-latest}"

# ── Detect OS + arch ────────────────────────────────────────────
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)  OS_NAME="linux" ;;
  Darwin) OS_NAME="macos" ;;
  *)
    echo "Unsupported OS: $OS"
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64)          ARCH_NAME="amd64" ;;
  arm64 | aarch64) ARCH_NAME="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH"
    exit 1
    ;;
esac

SUFFIX="${OS_NAME}-${ARCH_NAME}"

# ── Resolve version ──────────────────────────────────────────────
if [ "$VERSION" = "latest" ]; then
  VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | grep '"tag_name"' | sed 's/.*"tag_name": *"\(.*\)".*/\1/')
fi

echo "Installing SafeBase ${VERSION} (${SUFFIX})..."

# ── Download binaries ────────────────────────────────────────────
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

curl -fsSL "${BASE_URL}/safebase-proxy-${SUFFIX}" -o /tmp/safebase-proxy
curl -fsSL "${BASE_URL}/safebase-mcp-${SUFFIX}"   -o /tmp/safebase-mcp
curl -fsSL "${BASE_URL}/safebase-${SUFFIX}"       -o /tmp/safebase

chmod +x /tmp/safebase-proxy /tmp/safebase-mcp /tmp/safebase

# ── Install ──────────────────────────────────────────────────────
if [ -w "$INSTALL_DIR" ]; then
  mv /tmp/safebase-proxy "${INSTALL_DIR}/safebase-proxy"
  mv /tmp/safebase-mcp   "${INSTALL_DIR}/safebase-mcp"
  mv /tmp/safebase       "${INSTALL_DIR}/safebase"
else
  sudo mv /tmp/safebase-proxy "${INSTALL_DIR}/safebase-proxy"
  sudo mv /tmp/safebase-mcp   "${INSTALL_DIR}/safebase-mcp"
  sudo mv /tmp/safebase       "${INSTALL_DIR}/safebase"
fi

# ── Download default config if not present ───────────────────────
if [ ! -f "safebase.yml" ]; then
  curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/safebase.yml" \
    -o safebase.yml
  echo "Created safebase.yml — edit it to point to your database."
fi

echo ""
echo "SafeBase ${VERSION} installed."
echo ""
echo "  safebase check \"DELETE FROM users\"     # rate a query"
echo "  safebase-proxy --config safebase.yml   # start the proxy"
echo "  safebase-mcp   --config safebase.yml   # start the MCP server"
echo ""

# ── Auto-configure MCP for Claude Desktop ───────────────────────
CLAUDE_CFG_DIR="${HOME}/Library/Application Support/Claude"
CLAUDE_CFG="${CLAUDE_CFG_DIR}/claude_desktop_config.json"
MCP_BINARY="${INSTALL_DIR}/safebase-mcp"
CONFIG_PATH="$(pwd)/safebase.yml"

if [ "$OS_NAME" = "macos" ] && [ -d "$CLAUDE_CFG_DIR" ]; then
  echo "Claude Desktop detected. Adding SafeBase MCP server..."

  if [ ! -f "$CLAUDE_CFG" ]; then
    echo '{}' > "$CLAUDE_CFG"
  fi

  # Use Python (always available on macOS) to safely merge JSON
  python3 - "$CLAUDE_CFG" "$MCP_BINARY" "$CONFIG_PATH" <<'PYEOF'
import json, sys

cfg_path  = sys.argv[1]
mcp_bin   = sys.argv[2]
cfg_file  = sys.argv[3]

with open(cfg_path) as f:
    cfg = json.load(f)

cfg.setdefault("mcpServers", {})
cfg["mcpServers"]["safebase"] = {
    "command": mcp_bin,
    "args": ["--config", cfg_file]
}

with open(cfg_path, "w") as f:
    json.dump(cfg, f, indent=2)

print("  Added 'safebase' to Claude Desktop MCP servers.")
print("  Restart Claude Desktop to activate.")
PYEOF
fi

# ── Print Cursor config ──────────────────────────────────────────
echo ""
echo "To add SafeBase to Cursor, add this to .cursor/mcp.json:"
echo ""
cat <<JSON
{
  "mcpServers": {
    "safebase": {
      "command": "${MCP_BINARY}",
      "args": ["--config", "${CONFIG_PATH}"]
    }
  }
}
JSON
echo ""
echo "Done."
