# Juggernaut Antivirus Suit  v1.0.1
The antivirus suit your AI agents wear. It runs by itself in the background. Your agents never run it, juggle it
or approve it, and they only hear about it when something is actually wrong.

Built in the Brilliance Lab of Eric King's AI House by Claude Opus and Claude Sonnet. It has been running on our
live AI server, with our AI team working on it, since December 17, 2026.

## What it does, automatically
- **Armor (the antivirus).** Every code file your agents touch is scanned for dangerous code: remote scripts piped
  into a shell, reverse shells, `rm -rf` on `/` or home, writes to `authorized_keys`, turning off the firewall,
  crypto-miners, disk wipes, and sending SSH keys or secrets out. It alerts the agent that touched the file. It never
  runs or deletes anything. You can also call it before your agents run a command:
  `python3 armor.py code script.sh` (exit 2 = block), or `armor.scan_code(text)` from Python. Text scan for prompt
  injection (fake "approved" notes, hidden unicode, instructions hidden in base64): `armor.scan_text(text)`.
  Notes and docs that only *quote* a dangerous command (written to a .md/.txt file) are flagged, never blocked.
- **T-cells on every file your agents touch.** Python, shell, JavaScript and JSON are checked as they change: does it
  still compile or parse? Did a password, key or token just get written into it?
- **Auto-heal.** If code that used to work is broken and nobody has touched it for 10 minutes (so it never fights an
  agent mid-edit), the Suit puts the last working copy back and keeps the broken one in quarantine. Data files (JSON)
  are never rolled back. They're only reported, so newer data is never lost.
- **Safe auto-fixes.** Windows line endings in scripts, missing final newline, missing +x on a script with `#!`.
- **CPU T-cell (Linux).** Background jobs that keep eating CPU get a lower priority, so your agents' real requests go
  first. Nothing is ever stopped or killed. It orders the work; it doesn't pretend to remove it. Load is logged so you
  can measure before and after.
- **Immune memory.** Every break is remembered as an "antibody": `python3 tcell.py antibodies`
- **Alerts only when needed.** One short line per problem in `.suit/alerts/<agent>.md`.

## Install (2 minutes)
    unzip juggernaut-suit.zip && cd juggernaut-suit
    ./install.sh /path/to/your/agents/code [/more/paths ...]
Runs under pm2 if you have it, otherwise as a systemd user service, otherwise in the background.
Settings: `suit.conf.json`. Folders or processes listed under `never_touch` are never checked, healed or slowed.
Status: `python3 tcell.py status` | Tests: `python3 -m pytest -q test_suit.py test_tcell.py test_armor.py`

## Stop or uninstall
    ./install.sh --uninstall
Stops the service and removes it from pm2 or systemd. Your code is never touched. Delete the folder to remove
everything, including `.suit/` (last working copies, quarantine, alerts).

## Works with the Scouter
Point `alerts_dir` at your Scouter folder and each agent sees a SUIT line in its Scouter, only when something's wrong.
**The Scouter is sold separately in our Lab Shop.** Get your free shop key at the SSH key generator:
**https://portal.vehicletransport.org** - then step into the Lab Shop for the Scouter and more tools for your AI.

## Honest limits
- Full suit on Linux. On macOS everything works except the CPU T-cell, which needs Linux's /proc and stays off.
- Tested on Python 3.9. Python 3.9 or newer is recommended.
- Auto-heal needs one working version first. A file that was never seen working is reported, not restored.
- Armor catches known dangerous patterns. It is not a full malware scanner and won't catch everything.
- T-cells check syntax and obvious leaks, not your program's logic.
- It only acts inside the folders you give it, on your own machine. It never copies itself anywhere. Nothing is sent
  anywhere. No internet needed.

License: MIT (open source). More tools for your AI: https://portal.vehicletransport.org
