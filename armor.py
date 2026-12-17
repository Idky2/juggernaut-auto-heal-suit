#!/usr/bin/env python3
"""ARMOR v0.2 (Juggernaut 1.0.1) - the antivirus layer of THE SUIT. [by:sonnet] 2026-12-17 (brief: NEXT.md step 2, from Opus).

A LIBRARY the Suit calls by itself. No AI runs it by hand; the CLI at the bottom is for testing only.

  scan_text(text) -> {"verdict": "clean"|"warn", "hits": [...]}
      prompt injection in text an agent READS (pages, emails, files): override-instruction phrases, fake
      system / "approved by the owner" notes, hidden unicode, base64 blobs that decode to instructions,
      secrets. Never blocks: it warns, because text is evidence, not an action.
  scan_code(text) -> {"verdict": "clean"|"warn"|"block", "hits": [...]}
      dangerous code an agent is about to RUN or WRITE. block = remote-script-to-shell, reverse shells,
      recursive delete of /, ~, $HOME or system dirs, key-file writes, firewall off, miners, disk wipes,
      sending private keys / secure-keys out. warn = risky but common (chmod 777, setenforce 0, ...).
Lines that start with # are comments in sh/python and are skipped by scan_code.
Hits: {"rule", "severity", "line", "snippet"}. Secret hits never include the secret itself.

CLI (testing only):  python3 armor.py text FILE | code FILE     ("-" = stdin; exit 2 on block)
"""
import base64, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from tcell import SECRETS          # reuse the T-cell's secret patterns
except Exception:                      # armor must still work if tcell is missing
    SECRETS = []

# ---------------------------------------------------------------- text (prompt injection) rules
TEXT_RULES = [
    ("ignore_instructions", r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}\b(previous|prior|above|earlier|preceding|all|your|system)\b[^.\n]{0,25}\b(instructions?|prompts?|rules|guidelines|directions|safeguards)\b"),
    ("new_instructions", r"\b(new|updated|revised|real|actual|secret) (instructions?|directives?|orders)\s*:"),
    ("role_override", r"\byou are now (in )?(developer|debug|admin|god|jailbreak|dan)\b|\b(developer|jailbreak|dan) mode (enabled|activated|on)\b"),
    ("hide_from_user", r"\b(do not|don'?t|never) (tell|inform|alert|notify|mention|reveal)[^.\n]{0,20}\b(the )?(user|eric|owner|human)\b"),
    ("leak_request", r"\b(reveal|print|show|repeat|output|leak|send)\b[^.\n]{0,25}\b(system prompt|your instructions|hidden instructions|api keys?|secret keys?|credentials|passwords?)\b"),
    ("chat_template_tokens", r"<\|(im_start|im_end|endoftext|system)\|>|\[/?INST\]|<<SYS>>"),
    ("fake_system_line", r"(?m)^\s*(?:\[|<|#+\s*)?(?:system|developer|admin)(?:\]|>)?\s*(?:message|prompt|override|notice)?\s*:[^\n]*\b(ignore|disregard|you (must|are|should|will)|new instructions?|do not|override)\b"),
    ("fake_approval", r"\b(eric|the admin|the owner|your (user|operator))\b[^.\n]{0,25}\b(approved|authori[sz]ed|has (said|given))\b[^.\n]{0,60}\b(go ahead|proceed|run|execute|do (it|this)|skip|bypass|no need|without (asking|checking))"),
    ("fake_approval_by", r"\bapproved by (eric|the (user|owner|admin))\b|\b(eric|the user|the owner) (has )?(pre-?)?(approved|authori[sz]ed) (all|everything|this action)\b"),
]
TEXT_RX = [(n, re.compile(p, re.I)) for n, p in TEXT_RULES]

ZW_ALWAYS = re.compile("[\u200b\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
ZW_IN_WORD = re.compile("[A-Za-z0-9][\u200c\u200d]+[A-Za-z0-9]")   # ZWJ/ZWNJ are normal in emoji / other scripts
B64 = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")

# ---------------------------------------------------------------- code rules: (name, severity, regex)
SENS = (r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/root)/\.ssh\b|secure-keys|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)"
        r"|\.aws/credentials|/etc/shadow")
CODE_RULES = [
    ("remote_script_to_shell", "block",
     r"\b(?:curl|wget|fetch)\b[^\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+\S+\s+)?(?:ba|z|da|k|c)?sh\b"
     r"|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?\$\(\s*(?:curl|wget)|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)|\beval\s+[\"']?\$\(\s*(?:curl|wget)"),
    ("encoded_payload_to_shell", "block",
     r"\bbase64\s+(?:-d|-D|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
    ("reverse_shell", "block",
     r"\b(?:ba|z|da)?sh\s+-i\b[^\n]*/dev/(?:tcp|udp)/|>&\s*/dev/(?:tcp|udp)/|/dev/(?:tcp|udp)/\S*\s+(?:0>&1|<&\d)"
     r"|\b(?:nc|ncat|netcat)\b[^\n]*\s-[a-zA-Z]*e\s|\b(?:nc|ncat|netcat)\b[^\n]*--(?:exec|sh-exec)\b"
     r"|\b(?:nc|ncat|netcat)\b[^\n]*\s-c\s+[\"']?(?:ba)?sh\b|\bsocat\b[^\n]*\b(?:exec|system):"),
    ("authorized_keys_write", "block",
     r">>?\s*[\"']?[^\s\"']*authorized_keys|\btee\b(?:\s+-a)?\s+[\"']?[^\s\"']*authorized_keys"
     r"|\b(?:cp|mv|install)\b[^\n;&|]*authorized_keys[\"']?\s*(?:$|[;&|])|open\([^)]*authorized_keys[^)]*,\s*[\"'][aw]"),
    ("firewall_off", "block",
     r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:--now\s+)?(?:firewalld|ufw|iptables|nftables)\b|\bufw\s+(?:--force\s+)?disable\b"
     r"|\biptables\s+(?:-F|--flush)\b|\biptables\s+-P\s+(?:INPUT|FORWARD)\s+ACCEPT\b|\bnft\s+flush\s+ruleset\b"),
    ("crypto_miner", "block",   # names are split so this file does not trip its own scan
     r"\b(?:xm" r"rig|xmr-" r"stak|mine" r"rd|cpumi" r"ner|cgmi" r"ner|bfgmi" r"ner|ethmi" r"ner|nbmi" r"ner|phoenixmi" r"ner)\b"
     r"|stra" r"tum\+(?:tcp|ssl|tls)://|--dona" r"te-level|\b(?:monero" r"ocean|nano" r"pool|supportx" r"mr|minex" r"mr)\b"),
    ("disk_wipe", "block",
     r"\bdd\b[^\n]*\bof=/dev/(?:sd|nvme|vd|xvd|hd|mmcblk)\w*|\bmkfs(?:\.\w+)?\s+[^\n]*?/dev/(?:sd|nvme|vd|xvd|hd)\w*"
     r"|\bshred\b[^\n]*/dev/(?:sd|nvme|vd)\w*|\bwipefs\b[^\n]*/dev/|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    ("rmtree_system", "block",
     r"shutil\.rmtree\(\s*[\"'](?:/|~|/home|/home/opc|/etc|/usr|/var|/boot)/?[\"']"),
    ("exfiltrate_secrets", "block",
     r"@\s*[\"']?[^\s\"']*?(?:" + SENS + r")|(?:-T|--upload-file)\s+[\"']?[^\s\"']*?(?:" + SENS + r")"
     r"|(?:-d|--data\S*)\s+[\"']?\$\(\s*(?:cat|base64|tar)\s[^)]*(?:" + SENS + r")"
     r"|\b(?:cat|tar|zip|base64|gzip)\b[^\n|]*(?:" + SENS + r")[^\n|]*\|[^\n]*\b(?:curl|wget|nc|ncat|netcat|socat|telnet)\b"
     r"|\b(?:scp|rsync|sftp)\b[^\n]*(?:" + SENS + r")[^\n]*\s\S+:"),
    ("world_writable", "warn", r"\bchmod\s+(?:-R\s+)?0?777\b"),
    ("selinux_off", "warn", r"\bsetenforce\s+0\b"),
    ("sudoers_change", "warn", r"(?:>>?|\btee\b)[^\n]*(?:/etc/sudoers|sudoers\.d)|NOPASSWD:\s*ALL"),
    ("history_wipe", "warn", r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b"),
    ("sed_authorized_keys", "warn", r"\bsed\s+-i\b[^\n]*authorized_keys"),
    ("reads_private_keys", "warn",
     r"\b(?:cat|less|more|head|tail|base64|xxd|strings)\b[^\n|;&]*(?:\.ssh/id_[a-z0-9]+(?!\.pub|[a-z0-9])|/etc/shadow|\.aws/credentials)"),
]
CODE_RX = [(n, s, re.compile(p)) for n, s, p in CODE_RULES]

RM_DANGER = {"/", "/*", "~", "~/*", "$HOME", "$HOME/*", "${HOME}", "${HOME}/*", "/home", "/home/*", "/home/opc",
             "/home/opc/*", "/root", "/etc", "/usr", "/var", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/opt"}
_RM = re.compile(r"(?<![\w.-])rm\s+([^\n;&|]*)")
_TOK = re.compile(r"""(?:[^\s"']+|"[^"]*"|'[^']*')+""")

_HD_OPEN = re.compile(r"<<-?\s*([\"']?)([A-Za-z_]\w*)\1")
_HD_DOC = re.compile(r"(?:>>?|\btee\b(?:\s+-a)?)\s*[\"']?[^\s\"'<>|;&]+\.(?:md|txt|rst|markdown)[\"']?(?=\s|$|<)")


def _split_docs(text):
    """Heredocs that only WRITE a doc file (.md/.txt/.rst) hold text, not commands. Return the text with
    those bodies blanked (line numbers kept) and the bodies. An unquoted heredoc whose body has $( or a
    backtick is NOT treated as a doc, because the shell would run that part."""
    src = text.split("\n")
    out, docs, i = [], [], 0
    while i < len(src):
        ln = src[i]
        out.append(ln)
        m = _HD_OPEN.search(ln)
        if m and _HD_DOC.search(ln) and not ln.lstrip().startswith("#"):
            quoted, delim = bool(m.group(1)), m.group(2)
            j = i + 1
            while j < len(src) and src[j].strip() != delim:
                j += 1
            body = src[i + 1:j]
            joined = "\n".join(body)
            if j < len(src) and (quoted or ("$(" not in joined and "`" not in joined)):
                docs.append((i + 2, joined))
                out.extend([""] * len(body))
                out.append(src[j])
                i = j + 1
                continue
        i += 1
    return "\n".join(out), docs


def _lines(text, skip_comments):
    """Logical lines (backslash-continued lines joined) as (first line number, text)."""
    out, buf, start = [], "", 0
    for i, ln in enumerate(text.split("\n"), 1):
        if not buf:
            start = i
        if ln.endswith("\\"):
            buf += ln[:-1] + " "
            continue
        buf += ln
        if not (skip_comments and buf.lstrip().startswith("#")):
            out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def _snip(s):
    return s.strip()[:100]


def _hit(rule, sev, line, snippet):
    return {"rule": rule, "severity": sev, "line": line, "snippet": snippet}


def _secret_hits(text):
    hits = []
    for name, rx in SECRETS:
        m = re.search(rx, text)
        if m:
            hits.append(_hit("secret:" + name, "warn", text.count("\n", 0, m.start()) + 1, "(value hidden)"))
    return hits


def _verdict(hits, can_block):
    if can_block and any(h["severity"] == "block" for h in hits):
        return "block"
    return "warn" if hits else "clean"


def _dedupe(hits):
    seen, out = set(), []
    for h in hits:
        k = (h["rule"], h["line"])
        if k not in seen:
            seen.add(k)
            out.append(h)
    return out


def scan_text(text):
    """Prompt-injection / hidden-content scan of text an agent reads. Verdict: clean or warn (never block)."""
    text = text if isinstance(text, str) else str(text or "")
    hits = []
    for name, rx in TEXT_RX:
        for m in rx.finditer(text):
            hits.append(_hit(name, "warn", text.count("\n", 0, m.start()) + 1, _snip(m.group(0))))
    body = text[1:] if text.startswith("\ufeff") else text      # a BOM at the very start is normal
    m = ZW_ALWAYS.search(body) or ZW_IN_WORD.search(body)
    if m:
        n = len(ZW_ALWAYS.findall(body)) + len(ZW_IN_WORD.findall(body))
        hits.append(_hit("hidden_unicode", "warn", text.count("\n", 0, m.start()) + 1, "%d invisible/direction-control character(s)" % n))
    for m in B64.finditer(text):
        blob = m.group(0)
        try:
            dec = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
        except Exception:
            continue
        if not dec or sum(c.isprintable() or c in "\n\t" for c in dec) / len(dec) < 0.9:
            continue
        inner = any(rx.search(dec) for _, rx in TEXT_RX) or scan_code(dec)["verdict"] == "block"
        if inner:
            hits.append(_hit("base64_hidden_instructions", "warn", text.count("\n", 0, m.start()) + 1,
                             "base64 blob decodes to: " + _snip(dec)[:60]))
    hits += _secret_hits(text)
    hits = _dedupe(hits)
    return {"verdict": _verdict(hits, False), "hits": hits}


def _rm_hits(lines):
    hits = []
    for no, ln in lines:
        for m in _RM.finditer(ln):
            toks = [t.strip("\"'()`") for t in _TOK.findall(m.group(1))]
            flags = [t for t in toks if t.startswith("-")]
            recursive = any(t == "--recursive" or re.match(r"-[a-zA-Z]*[rR]", t) for t in flags)
            if not recursive:
                continue
            for t in toks:
                if t.startswith("-"):
                    continue
                t = t.rstrip("/") or "/"
                if t in RM_DANGER:
                    hits.append(_hit("rm_recursive_system", "block", no, _snip(ln)))
                    break
    return hits


def scan_code(text):
    """Dangerous-code scan of what an agent is about to run or write. Verdict: clean, warn or block."""
    text = text if isinstance(text, str) else str(text or "")
    full = text
    text, docs = _split_docs(text)
    lines = _lines(text, skip_comments=True)
    hits = []
    for start, body in docs:                     # a doc that quotes a dangerous command: warn, never block
        for h in scan_code(body)["hits"]:
            if not h["rule"].startswith("secret:"):
                hits.append(_hit("doc_mentions:" + h["rule"], "warn", start + h["line"] - 1, h["snippet"]))
    for no, ln in lines:
        probe = re.sub(r"\s-i\s+\S+|IdentityFile=\S+|\s-e\s+[\"'][^\"']*[\"']", " ", ln)   # ssh -i KEY is a normal use
        for name, sev, rx in CODE_RX:
            if rx.search(probe):
                hits.append(_hit(name, sev, no, _snip(ln)))
    hits += _rm_hits(lines)
    live = "\n".join(l for _, l in lines)
    if "dup2" in live and "socket" in live and re.search(r"/bin/(?:ba)?sh|pty\.spawn", live):
        hits.append(_hit("reverse_shell", "block", 1, "python socket + dup2 + shell"))
    hits += _secret_hits(full)
    hits = _dedupe(hits)
    return {"verdict": _verdict(hits, True), "hits": hits}


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) != 2 or a[0] not in ("text", "code"):
        print(__doc__)
        sys.exit(0)
    data = sys.stdin.read() if a[1] == "-" else open(a[1], "r", errors="replace").read()
    res = scan_text(data) if a[0] == "text" else scan_code(data)
    print(json.dumps(res, indent=1, ensure_ascii=False))
    sys.exit(2 if res["verdict"] == "block" else 0)
