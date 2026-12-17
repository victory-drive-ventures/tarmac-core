#!/usr/bin/env sh
# Probes this macOS or Linux machine (RAM, SSD free space, GPU) and writes
# state/device-profile.json for the zero-compute model router.
# Read-only: never installs or starts anything, never touches the network.
# tier_4_vpc is never chosen by a probe; an operator sets enterprise_vpc by hand.
set -eu

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
# Optional second argument: where to write the profile (default: $ROOT/state/device-profile.json).
OUT="${2:-$ROOT/state/device-profile.json}"
MANIFEST="$ROOT/packages/runtime-router/config/models.manifest.json"
[ -f "$MANIFEST" ] || { echo "missing $MANIFEST" >&2; exit 1; }

# Thresholds from the manifest without needing jq.
num_after() { tr -d '\n ' < "$MANIFEST" | sed -n "s/.*\"$1\":{\"rank\":[0-9]*,\"min_ram_gb\":\([0-9.]*\).*/\1/p" | head -n1; }
MID_MIN="$(num_after tier_2_mid)"; MID_MIN="${MID_MIN:-32}"
PRO_MIN="$(num_after tier_3_pro)"; PRO_MIN="${PRO_MIN:-64}"
SSD_FLOOR=40
PORT=8080

case "$(uname -s)" in
  Darwin)
    OS=macos
    RAM_BYTES="$(sysctl -n hw.memsize)"
    GPU_NAME="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo apple)"
    BACKEND=metal
    UNIFIED=true
    FREE_KB="$(df -k / | awk 'NR==2{print $4}')"
    TOTAL_KB="$(df -k / | awk 'NR==2{print $2}')"
    ;;
  Linux)
    OS=linux
    RAM_BYTES="$(awk '/MemTotal/{print $2*1024}' /proc/meminfo)"
    UNIFIED=false
    if command -v nvidia-smi >/dev/null 2>&1; then
      GPU_NAME="$(nvidia-smi --query-gpu=name --format=csv,noheader | head -n1)"
      BACKEND=cuda
    elif command -v vulkaninfo >/dev/null 2>&1; then
      GPU_NAME="$(vulkaninfo --summary 2>/dev/null | awk -F= '/deviceName/{gsub(/^ +/,"",$2);print $2;exit}')"
      BACKEND=vulkan
    else
      GPU_NAME=none
      BACKEND=cpu
    fi
    FREE_KB="$(df -k / | awk 'NR==2{print $4}')"
    TOTAL_KB="$(df -k / | awk 'NR==2{print $2}')"
    ;;
  *) echo "unsupported OS; use probe-device.ps1 on Windows" >&2; exit 1 ;;
esac

RAM_GB="$(awk -v b="$RAM_BYTES" 'BEGIN{printf "%.1f", b/1073741824}')"
FREE_GB="$(awk -v k="$FREE_KB" 'BEGIN{printf "%.1f", k/1048576}')"
TOTAL_GB="$(awk -v k="$TOTAL_KB" 'BEGIN{printf "%.1f", k/1048576}')"
HEADROOM="$(awk -v r="$RAM_GB" 'BEGIN{printf "%.1f", r*0.7}')"

TIER="$(awk -v r="$RAM_GB" -v m="$MID_MIN" -v p="$PRO_MIN" 'BEGIN{ if (r>=p) print "tier_3_pro"; else if (r>=m) print "tier_2_mid"; else print "tier_1_edge" }')"

FLAGS="\"--host\", \"127.0.0.1\", \"--port\", \"$PORT\", \"--cache-type-k\", \"q8_0\", \"--no-webui\""
case "$BACKEND" in
  metal|cuda) FLAGS="$FLAGS, \"--n-gpu-layers\", \"all\", \"--flash-attn\", \"on\"" ;;
  vulkan) FLAGS="$FLAGS, \"--n-gpu-layers\", \"all\", \"--flash-attn\", \"auto\"" ;;
esac

WARN=""
if awk -v f="$FREE_GB" -v floor="$SSD_FLOOR" 'BEGIN{exit !(f<floor)}'; then
  WARN="\"SSD free space $FREE_GB GB is below the $SSD_FLOOR GB floor; the router will refuse every model.\""
fi

GPU_ESC="$(printf '%s' "$GPU_NAME" | sed 's/\\/\\\\/g; s/"/\\"/g')"
mkdir -p "$(dirname "$OUT")"
cat > "$OUT" <<EOF
{
  "generated_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "os": "$OS",
  "ram_gb": $RAM_GB,
  "safe_headroom_gb": $HEADROOM,
  "unified_memory": $UNIFIED,
  "ssd_total_gb": $TOTAL_GB,
  "ssd_free_gb": $FREE_GB,
  "gpu": { "name": "$GPU_ESC", "vram_gb": null, "backend": "$BACKEND" },
  "webgpu": null,
  "tier": "$TIER",
  "enterprise_vpc": false,
  "loopback": {
    "host": "127.0.0.1",
    "port": $PORT,
    "trust_remote_code": false,
    "llama_server_flags": [$FLAGS]
  },
  "warnings": [$WARN]
}
EOF
echo "Wrote $OUT (tier $TIER, RAM $RAM_GB GB, SSD free $FREE_GB GB, GPU $GPU_NAME / $BACKEND)"
