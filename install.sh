#!/bin/bash
# Juggernaut Auto Heal Suit - one-time install. Runs as a background service for the current user.
# Usage: ./install.sh /path/to/agents/code [/another/path ...]    Stop/remove: ./install.sh --uninstall
set -e
D="$(cd "$(dirname "$0")" && pwd)"
if [ "$1" = "--uninstall" ]; then
  command -v pm2 >/dev/null && pm2 delete juggernaut-suit >/dev/null 2>&1 && pm2 save >/dev/null 2>&1 && echo "removed from pm2"
  if [ -f ~/.config/systemd/user/juggernaut-suit.service ]; then
    systemctl --user disable --now juggernaut-suit 2>/dev/null; rm -f ~/.config/systemd/user/juggernaut-suit.service
    systemctl --user daemon-reload 2>/dev/null; echo "removed systemd user service"
  fi
  pkill -f "$D/suit.py" 2>/dev/null && echo "stopped background process"
  echo "Juggernaut Suit is off. Your code was not touched. Delete this folder to remove everything."; exit 0
fi
[ $# -ge 1 ] || { echo "usage: ./install.sh /path/to/your/agents/code [...]   |   ./install.sh --uninstall"; exit 1; }
python3 - "$D/suit.conf.json" "$@" <<'PY'
import json, sys, os
p = sys.argv[1]; c = json.load(open(p)); c["watch"] = [os.path.realpath(x) for x in sys.argv[2:]]
json.dump(c, open(p, "w"), indent=2); print("watching:", ", ".join(c["watch"]))
PY
if command -v pm2 >/dev/null; then
  pm2 start "$D/suit.py" --name juggernaut-suit --interpreter python3 --cwd "$D" && pm2 save
elif command -v systemctl >/dev/null && systemctl --user status >/dev/null 2>&1; then
  mkdir -p ~/.config/systemd/user
  printf '[Unit]\nDescription=Juggernaut Auto Heal Suit\n[Service]\nWorkingDirectory=%s\nExecStart=/usr/bin/env python3 %s/suit.py\nRestart=always\n[Install]\nWantedBy=default.target\n' "$D" "$D" > ~/.config/systemd/user/juggernaut-suit.service
  systemctl --user daemon-reload && systemctl --user enable --now juggernaut-suit
else
  nohup python3 "$D/suit.py" >> "$D/suit.log" 2>&1 &
  echo "started in the background (add it to your startup if you reboot)"
fi
echo "Juggernaut Suit is on. Alerts: $D/.suit/alerts/ (or your Scouter). Status: python3 $D/tcell.py status"
