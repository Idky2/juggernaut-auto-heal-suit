#!/usr/bin/env python3
"""JUGGERNAUT AUTO HEAL SUIT v1.0.1 - automatic. [by:claude] Opus, 2026-12-17. Eric: "all of it automatic; the AI doesn't juggle
anything; the Scouter lets the AI know if something is wrong; otherwise it just works."

No AI runs a command, turns it on, or approves anything. This daemon (pm2 "suit", low priority):
  * follows the House doorway log: every file an AI writes or edits is checked by a T-cell within ~20 s,
    and the break is credited to the AI that touched it
  * every 15 min, sweeps recently changed code in the House and the Lab (catches anything the log missed)
  * HEALS code automatically: if a .py/.sh/.js/.mjs file that used to work is broken and nobody has
    touched it for 10 minutes (so it never undoes an edit in progress), it restores the last working copy
    and keeps the broken one in quarantine
  * JSON/data files are never rolled back (that could erase newer data) - only reported
  * leaked secrets are reported, never rewritten
  * tells the right AI through its Scouter only when something is wrong (scouter/suit/<ai>.md)
  * skips Eric's protected list, backups, node_modules, .git and data folders; never leaves this server
"""
import json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("SUIT_HOME", os.path.join(HERE, ".suit"))
sys.path.insert(0, HERE)
import tcell

CONF = {}
try:
    CONF = json.load(open(os.environ.get("SUIT_CONF") or os.path.join(HERE, "suit.conf.json")))
except Exception:
    pass
# Eric 2026-12-17: the Suit never touches the Brilliance modules (files or processes).
NEVER_TOUCH = CONF.get("never_touch", [])
DOOR = os.environ.get("SUIT_DOOR", "/home/opc/apps/_workspace/house-mind/data/doorway.jsonl")
SCOUT = os.environ.get("SUIT_SCOUT") or CONF.get("alerts_dir") or os.path.join(os.environ["SUIT_HOME"], "alerts")
PROTECTED = CONF.get("protected_file", "")
ROOTS = [os.path.realpath(r) for r in (os.environ.get("SUIT_ROOTS") or ":".join(CONF.get("watch", [])) or os.getcwd()).split(":") if r]
CODE = (".py", ".sh", ".js", ".mjs")
CHECK = CODE + (".json",)
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "data", ".suit", "backups", "venv", ".venv", ".venv312", "products-staging", "dist", "build"}
GRACE = int(os.environ.get("SUIT_GRACE", "600"))
SWEEP = int(CONF.get("sweep_seconds", 900 if os.path.exists(os.environ.get("SUIT_DOOR", "/home/opc/apps/_workspace/house-mind/data/doorway.jsonl")) else 60))
MAXSIZE = 2_000_000
PATH_RX = re.compile(r"(/(?:home|tmp)/[\w./@+-]+\.(?:py|sh|js|mjs|json))\b") if os.environ.get("SUIT_TEST") else re.compile(r"(/home/opc/[\w./@+-]+\.(?:py|sh|js|mjs|json))\b")
STATE = os.path.join(os.environ["SUIT_HOME"], "daemon.json")


def _load():
    try:
        return json.load(open(STATE))
    except Exception:
        return {"door_offset": None, "pending": {}, "owner": {}, "last_sweep": 0, "alerts": []}


def _save(st):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    st["alerts"] = st["alerts"][-200:]
    json.dump(st, open(STATE, "w"))


def _protected():
    try:
        items = json.load(open(PROTECTED)).get("protected", [])
        return [str(k).strip() for it in items for k in it.get("match", []) if str(k).strip()]
    except Exception:
        return []


def eligible(p):
    if any(n and n in p for n in NEVER_TOUCH):
        return False
    if not p.endswith(CHECK) or ".bak" in p or "/." in p.replace("/home/opc/", "/"):
        return False
    if any(f"/{d}/" in p for d in SKIP_DIRS):
        return False
    if not any(p.startswith(r) for r in ROOTS):
        return False
    try:
        if os.path.getsize(p) > MAXSIZE:
            return False
    except OSError:
        return False
    return not any(k in p for k in _protected())


def tell(st, who, msg):
    who = re.sub(r"[^a-z0-9_-]", "", str(who or "untagged").lower()) or "untagged"
    rec = {"t": time.time(), "ai": who, "msg": msg}
    st["alerts"].append(rec)
    os.makedirs(SCOUT, exist_ok=True)
    mine = [a for a in st["alerts"] if a["ai"] == who and time.time() - a["t"] < 86400][-5:]
    lines = ["## 🛡️ SUIT (automatic - nothing for you to run)"] + [
        "- %s %s" % (time.strftime("%H:%M", time.localtime(a["t"])), a["msg"]) for a in mine]
    open(os.path.join(SCOUT, who + ".md"), "w").write("\n".join(lines) + "\n")
    allx = [a for a in st["alerts"] if time.time() - a["t"] < 86400][-15:]
    open(os.path.join(SCOUT, "_all.md"), "w").write("\n".join(
        ["# SUIT - last 24 h (automatic)"] + ["- %s [%s] %s" % (time.strftime("%m-%d %H:%M", time.localtime(a["t"])), a["ai"], a["msg"]) for a in allx]) + "\n")


try:
    import armor
except Exception:
    armor = None


def armor_scan(st, p, who):
    """[Armor, built by Sonnet] dangerous code in a file an agent touched -> tell that agent once per version."""
    if armor is None or not p.endswith(CODE):
        return
    try:
        text = open(p, errors="replace").read()
    except OSError:
        return
    key = "%s|%d" % (p, hash(text))
    seen = st.setdefault("armor_seen", [])
    if key in seen:
        return
    seen.append(key)
    st["armor_seen"] = seen[-3000:]
    res = armor.scan_code(text)
    if res["verdict"] == "block":
        h = [x for x in res["hits"] if x["severity"] == "block"][0]
        tell(st, who, "ARMOR: dangerous code in %s (line %s, %s). Not run, not deleted - look at it." % (p, h["line"], h["rule"]))


def inspect(st, p, who):
    """Check one file; heal code after the grace period. Returns what happened."""
    armor_scan(st, p, who)
    r = tcell.check(p, heal=False)
    probs = {x["kind"] for x in r["problems"]}
    if r["ok"]:
        if st["pending"].pop(p, None):
            tell(st, who, "fixed: %s works again" % p)
        if "secret" in probs:
            tell(st, who, "a password/key/token seems to be written in %s - move it out of the code into an environment variable or a secrets file outside these folders" % p)
        return "ok"
    if p.endswith(".json"):
        if p not in st["pending"]:
            st["pending"][p] = {"since": time.time(), "who": who, "reported": True, "json": True}
            tell(st, who, "broken JSON in %s (data files are reported, never rolled back): %s" % (p, r["problems"][0]["msg"][:120]))
        return "reported"
    pend = st["pending"].get(p)
    if not pend:
        st["pending"][p] = {"since": time.time(), "who": who, "mtime": os.path.getmtime(p)}
        return "pending"
    if os.path.getmtime(p) != pend.get("mtime"):
        pend.update(since=time.time(), mtime=os.path.getmtime(p), who=who or pend.get("who"))
        return "pending"
    if time.time() - pend["since"] < GRACE:
        return "pending"
    h = tcell.check(p, heal=True)
    if h.get("healed"):
        st["pending"].pop(p, None)
        tell(st, pend.get("who"), "auto-healed %s: it was broken for %d min (%s); restored the last working copy, broken one kept in .suit/quarantine" % (
            p, GRACE // 60, r["problems"][0]["msg"][:100]))
        return "healed"
    if not pend.get("reported"):
        pend["reported"] = True
        tell(st, pend.get("who"), "%s is broken and has no earlier working copy to restore: %s" % (p, r["problems"][0]["msg"][:120]))
    return "broken"


def from_doorway(st):
    try:
        size = os.path.getsize(DOOR)
    except OSError:
        return []
    off = st.get("door_offset")
    if off is None or off > size:
        st["door_offset"] = size
        return []
    out = []
    with open(DOOR) as f:
        f.seek(off)
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("kind") == "result":
                for p in PATH_RX.findall(str(r.get("target") or "")):
                    out.append((p, r.get("client")))
        st["door_offset"] = f.tell()
    return out


def sweep(st, since):
    out = []
    for root in ROOTS:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".") and ".bak" not in x]
            for fn in files:
                p = os.path.join(d, fn)
                if fn.endswith(CHECK):
                    try:
                        if os.path.getmtime(p) >= since:
                            out.append((p, st["owner"].get(p)))
                    except OSError:
                        pass
    return out


def once(st):
    seen = set()
    todo = from_doorway(st)
    for p, who in todo:
        st["owner"][p] = who or st["owner"].get(p)
    if time.time() - st.get("last_sweep", 0) >= SWEEP:
        todo += sweep(st, st.get("last_sweep") or time.time() - SWEEP)
        st["last_sweep"] = time.time()
    todo += [(p, v.get("who")) for p, v in list(st["pending"].items())]
    done = {}
    for p, who in todo:
        p = os.path.realpath(p)
        if p in seen or not os.path.exists(p) or not eligible(p):
            if not os.path.exists(p):
                st["pending"].pop(p, None)
            continue
        seen.add(p)
        done[p] = inspect(st, p, who or st["owner"].get(p))
    if len(st["owner"]) > 5000:
        st["owner"] = dict(list(st["owner"].items())[-3000:])
    _save(st)
    return done


# ---------------- CPU T-CELL ("defrag" for the processor) - [by:claude] Eric 2026-12-17 ----------------
# Background loops that keep eating CPU get a lower priority (nice 10) so the AIs' own requests go first.
# It never stops, kills or restarts anything; lowering priority doesn't reduce the work, it orders it.
KEEP_FAST = re.compile("|".join([re.escape(x) for x in CONF.get("keep_fast", [])] + [os.environ.get("SUIT_KEEP_FAST",
    r"ai-house|mcp|mind_server|house-mind|sshd|nginx|cloudflared|postgres|PM2|God Daemon|herdr|ttyd|"
    r"puppeteer-browser/chrome-data|server\.js|pocket|bash -lc|suit\.py|systemd")]), re.I)
BUSY = float(os.environ.get("SUIT_BUSY", "0.15"))     # share of one core, sustained
CPU_EVERY = 120
_cpu_prev = {}


def _proc_ticks():
    out = {}
    me = os.getuid()
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            if os.stat("/proc/" + pid).st_uid != me:
                continue
            f = open("/proc/%s/stat" % pid).read()
            rest = f[f.rfind(")") + 2:].split()
            ticks = int(rest[11]) + int(rest[12])
            nice = int(rest[16])
            cmd = open("/proc/%s/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
            out[int(pid)] = (ticks, nice, cmd)
        except Exception:
            continue
    return out


def cpu_tcell(st, now=None):
    if not os.path.isdir("/proc"):      # [Sonnet's review] macOS has no /proc: the CPU T-cell is Linux-only, stay quiet
        return []
    now = now or time.time()
    cur = _proc_ticks()
    hz = os.sysconf("SC_CLK_TCK")
    acted = []
    prev_t = _cpu_prev.get("t")
    if prev_t:
        dt = now - prev_t
        for pid, (ticks, nice, cmd) in cur.items():
            old = _cpu_prev["p"].get(pid)
            if not old or not cmd or nice >= 10 or KEEP_FAST.search(cmd) or any(k in cmd for k in _protected()) \
                    or any(n and n in cmd for n in NEVER_TOUCH):
                continue
            share = (ticks - old[0]) / hz / max(dt, 1)
            if share >= BUSY:
                try:
                    os.setpriority(os.PRIO_PROCESS, pid, 10)
                    acted.append((pid, round(share * 100), cmd[:90]))
                except Exception:
                    pass
    _cpu_prev["t"], _cpu_prev["p"] = now, cur
    if acted:
        log = st.setdefault("cpu", [])
        for pid, pct, cmd in acted:
            log.append({"t": now, "pid": pid, "pct": pct, "cmd": cmd, "load": os.getloadavg()[0]})
            tell(st, "suit", "CPU T-cell: %s used %d%% of a core in the background - lowered its priority so AI requests go first (still running)" % (cmd[:70], pct))
        st["cpu"] = log[-300:]
    st.setdefault("load", []).append([round(now), round(os.getloadavg()[0], 2)])
    st["load"] = st["load"][-2000:]
    return acted


def main():
    try:
        os.nice(10)
    except Exception:
        pass
    st = _load()
    if st.get("last_sweep", 0) == 0:
        st["last_sweep"] = time.time()   # first start: learn from now on, don't scan the whole disk at once
    while True:
        try:
            once(st)
            if time.time() - st.get("last_cpu", 0) >= CPU_EVERY:
                cpu_tcell(st)
                st["last_cpu"] = time.time()
                _save(st)
        except Exception as e:
            st["alerts"].append({"t": time.time(), "ai": "suit", "msg": "suit error %s" % type(e).__name__})
            _save(st)
        time.sleep(20)


if __name__ == "__main__":
    if "--once" in sys.argv:
        print(json.dumps(once(_load()), indent=1))
    else:
        main()
