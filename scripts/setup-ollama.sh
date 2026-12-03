#!/usr/bin/env bash
# Tune a local Ollama server for aws-arch-agent and pull a long-context code model.
#
#   scripts/setup-ollama.sh [--dry-run] [--model NAME] [--parallel N] [--remove-old] [--no-pull]
#
# What it does, on macOS and Linux:
#   1. Picks a model and OLLAMA_NUM_PARALLEL for this machine's RAM (docs/REFERENCE.md,
#      "Recommended models and Ollama tuning"), unless --model / --parallel say otherwise.
#   2. Sets the server settings: OLLAMA_FLASH_ATTENTION=1, OLLAMA_KV_CACHE_TYPE=q8_0,
#      OLLAMA_KEEP_ALIVE=10m, OLLAMA_MAX_LOADED_MODELS=1, OLLAMA_NUM_PARALLEL.
#        macOS:   launchctl setenv now, plus a LaunchAgent that sets them again at login.
#        Linux:   a systemd drop-in for ollama.service (needs sudo).
#        NixOS:   prints the services.ollama snippet; your configuration.nix owns the service.
#      Then restarts Ollama so it reads them.
#   3. Pulls the model and checks it with `ollama show`.
#   4. With --remove-old, removes llama3:8b (8k context: too short for the rule catalog).
#   5. Prints the agent-side setting: OLLAMA_CONCURRENCY to match OLLAMA_NUM_PARALLEL.
#
# --dry-run prints every command instead of running it. Run it again any time: each step
# overwrites what the last run wrote.
set -euo pipefail

DRY_RUN=0
MODEL=""
PARALLEL=""
REMOVE_OLD=0
PULL=1
OLD_MODEL="llama3:8b"
OLLAMA_URL="${OLLAMA_HOST:-http://localhost:11434}"
case "$OLLAMA_URL" in http://* | https://*) ;; *) OLLAMA_URL="http://$OLLAMA_URL" ;; esac

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --model) MODEL="${2:?--model needs a name}"; shift ;;
    --parallel) PARALLEL="${2:?--parallel needs a number}"; shift ;;
    --remove-old) REMOVE_OLD=1 ;;
    --no-pull) PULL=0 ;;
    -h | --help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
case "$PARALLEL" in "" | [1-9] | [1-9][0-9]) ;; *) echo "--parallel must be a whole number above zero" >&2; exit 2 ;; esac

say() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
run() {
  if [ "$DRY_RUN" = 1 ]; then printf '[dry-run] %s\n' "$*"; else "$@"; fi
}

ram_gb() {
  case "$(uname -s)" in
    Darwin) echo $(( $(sysctl -n hw.memsize) / 1024 / 1024 / 1024 )) ;;
    *) awk '/^MemTotal:/ { printf "%d\n", $2 / 1024 / 1024 }' /proc/meminfo ;;
  esac
}

# RAM tiers from docs/REFERENCE.md. A machine just under a tier (15 GB reported for 16 GB)
# lands in the tier below, which is the safe side.
RAM="$(ram_gb)"
if [ "$RAM" -ge 48 ]; then
  TIER_MODEL="qwen2.5-coder:32b"; TIER_PARALLEL=2
elif [ "$RAM" -ge 24 ]; then
  TIER_MODEL="qwen2.5-coder:14b"; TIER_PARALLEL=2
else
  TIER_MODEL="qwen2.5-coder:7b"; TIER_PARALLEL=1
fi
MODEL="${MODEL:-$TIER_MODEL}"
PARALLEL="${PARALLEL:-$TIER_PARALLEL}"
say "RAM: ${RAM} GB -> model ${MODEL}, OLLAMA_NUM_PARALLEL=${PARALLEL}"

SERVER_ENV=(
  "OLLAMA_FLASH_ATTENTION=1"
  "OLLAMA_KV_CACHE_TYPE=q8_0"
  "OLLAMA_KEEP_ALIVE=10m"
  "OLLAMA_MAX_LOADED_MODELS=1"
  "OLLAMA_NUM_PARALLEL=${PARALLEL}"
)

if ! command -v ollama >/dev/null 2>&1; then
  echo "ollama is not on PATH. Install it from https://ollama.com/download, then run this again." >&2
  exit 1
fi

wait_for_server() {
  [ "$DRY_RUN" = 1 ] && return 0
  for _ in $(seq 1 30); do
    if curl -fsS "${OLLAMA_URL}/api/tags" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "Ollama did not answer on ${OLLAMA_URL} within 30 s. Start it, then run this again." >&2
  exit 1
}

configure_macos() {
  local plist="$HOME/Library/LaunchAgents/io.aws-arch-agent.ollama-env.plist"
  local args="" kv
  for kv in "${SERVER_ENV[@]}"; do
    run launchctl setenv "${kv%%=*}" "${kv#*=}"
    args="${args}launchctl setenv ${kv%%=*} ${kv#*=}; "
  done
  say "Writing ${plist} so the settings survive a reboot"
  if [ "$DRY_RUN" = 1 ]; then
    printf '[dry-run] write %s\n' "$plist"
  else
    mkdir -p "$(dirname "$plist")"
    cat >"$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.aws-arch-agent.ollama-env</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>-c</string><string>${args}</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
EOF
  fi
  say "Restarting Ollama"
  if command -v brew >/dev/null 2>&1 && brew services list 2>/dev/null | grep -q '^ollama .*started'; then
    run brew services restart ollama
  else
    run osascript -e 'quit app "Ollama"' || true
    run sleep 2
    run open -a Ollama
  fi
}

configure_nixos() {
  warn "NixOS: the ollama service is declared in your configuration, so this script does not change it."
  echo "Add this to configuration.nix, then run: sudo nixos-rebuild switch"
  echo
  echo "  services.ollama.environmentVariables = {"
  local kv
  for kv in "${SERVER_ENV[@]}"; do
    printf '    %s = "%s";\n' "${kv%%=*}" "${kv#*=}"
  done
  echo "  };"
  echo
}

configure_systemd() {
  local dropin_dir="/etc/systemd/system/ollama.service.d"
  local dropin="${dropin_dir}/aws-arch-agent.conf"
  local body="[Service]"$'\n' kv
  for kv in "${SERVER_ENV[@]}"; do body+="Environment=\"${kv}\""$'\n'; done
  say "Writing ${dropin} (sudo)"
  if [ "$DRY_RUN" = 1 ]; then
    printf '[dry-run] write %s:\n%s' "$dropin" "$body"
  else
    sudo mkdir -p "$dropin_dir"
    printf '%s' "$body" | sudo tee "$dropin" >/dev/null
  fi
  run sudo systemctl daemon-reload
  run sudo systemctl restart ollama
}

configure_manual() {
  warn "No ollama.service found. Ollama reads these when it starts; export them before 'ollama serve':"
  local kv
  for kv in "${SERVER_ENV[@]}"; do echo "  export ${kv}"; done
}

case "$(uname -s)" in
  Darwin) configure_macos ;;
  Linux)
    if [ -e /etc/NIXOS ]; then
      configure_nixos
    elif command -v systemctl >/dev/null 2>&1 && systemctl cat ollama.service >/dev/null 2>&1; then
      configure_systemd
    else
      configure_manual
    fi
    ;;
  *) echo "Unsupported OS: $(uname -s). On Windows run scripts/setup-ollama.ps1." >&2; exit 1 ;;
esac

if [ "$PULL" = 1 ]; then
  wait_for_server
  say "Pulling ${MODEL}"
  run ollama pull "$MODEL"
  say "Checking ${MODEL}"
  if [ "$DRY_RUN" = 1 ]; then
    run ollama show "$MODEL"
  else
    ollama show "$MODEL" | grep -Ei 'context length|capabilities|completion' || ollama show "$MODEL"
  fi
fi

if [ "$REMOVE_OLD" = 1 ] && [ "$MODEL" != "$OLD_MODEL" ]; then
  if [ "$DRY_RUN" = 1 ] || ollama list 2>/dev/null | awk 'NR > 1 { print $1 }' | grep -qx "$OLD_MODEL"; then
    say "Removing ${OLD_MODEL}"
    run ollama rm "$OLD_MODEL"
  fi
fi

echo
say "Done. For aws-arch-agent, set in your shell profile or CI:"
echo "  export OLLAMA_CONCURRENCY=${PARALLEL}"
if [ "${OLLAMA_MODEL:-}" = "$OLD_MODEL" ]; then
  warn "OLLAMA_MODEL=${OLD_MODEL} is set and always wins: change it to ${MODEL} or unset it."
fi
