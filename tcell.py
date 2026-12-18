#!/usr/bin/env python3
"""T-CELL - the first part of THE SUIT (an immune system an AI wears). [by:claude] Opus, 2026-12-17.

Eric + Myco: "each AI has to notice broken code and patch it by hand. A suit that drops T-cell auto-heal
scripts into the code wherever we're working would take care of that as we go."

What a T-cell does to every file the AI touches:
  CHECK     does it still work?  .py compile | .json parse | .sh bash -n | .js/.mjs node --check
            + leaked secrets (API keys, tokens, private keys) + Windows line endings in scripts
  REMEMBER  every file that passes is kept as its "last known good" copy (immune memory per file)
  HEAL      (--heal) if a change broke a file that used to work: move the broken copy to quarantine,
            restore the last good one, say exactly what broke. Safe auto-fixes: CRLF -> LF in scripts,
            missing final newline, missing +x on a script with a #! line. Secrets are never "fixed",
            only reported.
  ANTIBODY  every break is recorded by its signature; repeated breaks become antibodies (immune memory
            shared by every AI wearing the suit) - the Lab Mind reads them to design real fixes.
  SENSE     state.json: files watched, healthy, healed, quarantined, last event, heat 0-100 (Scouter socket)
Default is ADVISE (report only). HEAL is opt-in per run. It only touches files it is pointed at; it never
spreads itself to other machines or folders.

  python3 tcell.py check FILE... [--heal]
  python3 tcell.py watch DIR [--heal] [--interval 5]
  python3 tcell.py status | antibodies
"""
import hashlib, json, os, re, shutil, subprocess, sys, time

HOME = os.environ.get("SUIT_HOME") or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".suit")
GOOD, QUAR = os.path.join(HOME, "good"), os.path.join(HOME, "quarantine")
STATE, ANTI = os.path.join(HOME, "state.json"), os.path.join(HOME, "antibodies.jsonl")
SECRETS = [
    ("aws_key", r"AKIA[0-9A-Z]{16}"),
    ("openai_style_key", r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    ("slack_token", r"\bxox[abpr]-[A-Za-z0-9-]{10,}"),
    ("telegram_bot_token", r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
SCRIPT_EXT = (".py", ".sh", ".js", ".mjs")


def _key(path):
    return hashlib.sha256(os.path.abspath(path).encode()).hexdigest()[:20]


def _state():
    try:
        return json.load(open(STATE))
    except Exception:
        return {"checked": 0, "healthy": 0, "broken": 0, "healed": 0, "quarantined": 0, "secrets": 0, "files": {}, "last_event": None}


def _save(st):
    os.makedirs(HOME, exist_ok=True)
    st["heat"] = min(100, 10 * (st.get("broken_now", 0)) + 25 * st.get("secrets_now", 0))
    json.dump(st, open(STATE, "w"), indent=1)


def _signature(kind, msg):
    m = re.sub(r"\d+", "N", str(msg))
    m = re.sub(r"['\"].*?['\"]", "'X'", m)
    return "%s: %s" % (kind, m[:140])


def _antibody(kind, msg, path):
    os.makedirs(HOME, exist_ok=True)
    with open(ANTI, "a") as f:
        f.write(json.dumps({"t": time.time(), "sig": _signature(kind, msg), "file": path}) + "\n")


def diagnose(path):
    """Return a list of problems: [(kind, message, fatal)]. fatal = the file no longer works."""
    probs = []
    try:
        raw = open(path, "rb").read()
    except Exception as e:
        return [("unreadable", str(e), True)]
    text = raw.decode("utf-8", errors="replace")
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext == ".py":
            compile(text, path, "exec")
        elif ext == ".json":
            json.loads(text)
        elif ext == ".sh":
            r = subprocess.run(["bash", "-n", path], capture_output=True, text=True, timeout=20)
            if r.returncode:
                raise SyntaxError(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "bash syntax error")
        elif ext in (".js", ".mjs") and shutil.which("node"):
            r = subprocess.run(["node", "--check", path], capture_output=True, text=True, timeout=30,  # pm2/IPC vars crash node: drop them
                               env={k: v for k, v in os.environ.items() if not k.startswith("NODE_CHANNEL")})
            if r.returncode:
                lines = [l for l in r.stderr.splitlines() if "Error" in l]
                raise SyntaxError(lines[0] if lines else "node syntax error")
    except Exception as e:
        probs.append(("syntax", "%s: %s" % (type(e).__name__, e), True))
    for name, rx in SECRETS:
        if re.search(rx, text):
            probs.append(("secret", "looks like a %s is written in this file" % name, False))
    if ext in SCRIPT_EXT and b"\r\n" in raw:
        probs.append(("crlf", "Windows line endings in a script", False))
    if raw and not raw.endswith(b"\n"):
        probs.append(("no_final_newline", "file doesn't end with a newline", False))
    if raw.startswith(b"#!") and not os.access(path, os.X_OK):
        probs.append(("not_executable", "script has #! but isn't executable", False))
    return probs


def check(path, heal=False):
    st = _state()
    st["checked"] += 1
    path = os.path.abspath(path)
    good = os.path.join(GOOD, _key(path))
    probs = diagnose(path)
    actions = []
    if heal:
        raw = open(path, "rb").read() if os.path.exists(path) else b""
        if any(k == "crlf" for k, _, _ in probs):
            raw = raw.replace(b"\r\n", b"\n"); open(path, "wb").write(raw); actions.append("fixed Windows line endings")
        if any(k == "no_final_newline" for k, _, _ in probs) and raw:
            open(path, "ab").write(b"\n"); actions.append("added final newline")
        if any(k == "not_executable" for k, _, _ in probs):
            os.chmod(path, os.stat(path).st_mode | 0o111); actions.append("made executable")
        if actions:
            probs = diagnose(path)
    fatal = [p for p in probs if p[2]]
    for k, m, _ in probs:
        if k in ("syntax", "secret"):
            _antibody(k, m, path)
    result = {"file": path, "ok": not fatal, "problems": [{"kind": k, "msg": m, "fatal": f} for k, m, f in probs], "actions": actions}
    if not fatal:
        os.makedirs(GOOD, exist_ok=True)
        shutil.copy2(path, good)
        json.dump({"path": path, "t": time.time()}, open(good + ".meta", "w"))
        st["healthy"] += 1
    else:
        st["broken"] += 1
        if heal and os.path.exists(good):
            os.makedirs(QUAR, exist_ok=True)
            q = os.path.join(QUAR, "%s.%s.broken" % (os.path.basename(path), time.strftime("%Y%m%d-%H%M%S")))
            shutil.copy2(path, q)
            shutil.copy2(good, path)
            st["healed"] += 1
            st["quarantined"] += 1
            result["actions"].append("restored last known good copy; broken version saved at %s" % q)
            result["healed"] = True
            result["ok"] = True            # [Sonnet's review] after a successful heal the file works again
            result["was_broken"] = [x for x in result["problems"] if x["fatal"]]
        elif not os.path.exists(good):
            result["note"] = "no last known good copy yet, so nothing to restore; fix by hand"
    if actions:
        st["healed"] += 1
    sec = sum(1 for p in probs if p[0] == "secret")
    st["secrets"] += sec
    st["files"][path] = {"ok": result["ok"], "t": time.time(), "problems": len(probs)}
    st["broken_now"] = sum(1 for f in st["files"].values() if not f["ok"])
    st["secrets_now"] = sec
    st["last_event"] = {"file": path, "ok": result["ok"], "actions": result["actions"], "t": time.strftime("%Y-%m-%d %H:%M:%S")}
    _save(st)
    return result


def watch(d, heal=False, interval=5, rounds=None):
    seen = {}
    n = 0
    while rounds is None or n < rounds:
        for root, dirs, files in os.walk(d):
            dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("node_modules", "__pycache__")]
            for f in files:
                p = os.path.join(root, f)
                if not p.endswith((".py", ".json", ".sh", ".js", ".mjs")):
                    continue
                try:
                    m = os.path.getmtime(p)
                except OSError:
                    continue
                if seen.get(p) != m:
                    r = check(p, heal)
                    seen[p] = os.path.getmtime(p)
                    if not r["ok"] or r["actions"]:
                        print(json.dumps(r))
        n += 1
        if rounds is None or n < rounds:
            time.sleep(interval)


def antibodies(top=15):
    from collections import Counter
    c = Counter()
    try:
        for l in open(ANTI):
            c[json.loads(l)["sig"]] += 1
    except FileNotFoundError:
        pass
    return [{"signature": s, "times": n} for s, n in c.most_common(top)]


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        print(__doc__); sys.exit(0)
    cmd, heal = a[0], "--heal" in a
    args = [x for x in a[1:] if not x.startswith("--")]
    if cmd == "check":
        out = [check(p, heal) for p in args]
        print(json.dumps(out, indent=1))
        sys.exit(0 if all(r["ok"] for r in out) else 1)
    elif cmd == "watch":
        iv = int(a[a.index("--interval") + 1]) if "--interval" in a else 5
        watch(args[0], heal, iv)
    elif cmd == "status":
        print(json.dumps(_state(), indent=1))
    elif cmd == "antibodies":
        print(json.dumps(antibodies(), indent=1))
