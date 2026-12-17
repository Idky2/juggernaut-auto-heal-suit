# [by:claude] T-cell tests. Run: cd projects/suit && python3 -m pytest -q -p no:cacheprovider test_tcell.py
import json, os, sys, tempfile
T = tempfile.mkdtemp()
os.environ["SUIT_HOME"] = os.path.join(T, ".suit")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tcell


def _w(name, text, mode="w"):
    p = os.path.join(T, name)
    with open(p, mode) as f:
        f.write(text)
    return p


def test_good_python_is_remembered():
    p = _w("a.py", "x = 1\n")
    r = tcell.check(p)
    assert r["ok"] and os.path.exists(os.path.join(tcell.GOOD, tcell._key(p)))


def test_advise_mode_reports_but_does_not_touch():
    p = _w("b.py", "def f():\n    return 1\n")
    tcell.check(p)
    _w("b.py", "def f(:\n")
    r = tcell.check(p)
    assert not r["ok"] and r["problems"][0]["kind"] == "syntax"
    assert open(p).read() == "def f(:\n"


def test_heal_restores_last_good_and_quarantines_broken():
    p = _w("c.py", "print('ok')\n")
    tcell.check(p)
    _w("c.py", "print('ok'\n")
    r = tcell.check(p, heal=True)
    assert r.get("healed") and open(p).read() == "print('ok')\n"
    assert any(f.startswith("c.py.") for f in os.listdir(tcell.QUAR))


def test_broken_json_and_no_good_copy_says_fix_by_hand():
    p = _w("d.json", "{\"a\": 1,}")
    r = tcell.check(p, heal=True)
    assert not r["ok"] and "fix by hand" in r.get("note", "")


def test_secret_is_reported_never_rewritten():
    tok = "123456789:" + "A" * 35
    p = _w("e.py", "TOKEN = '%s'\n" % tok)
    r = tcell.check(p, heal=True)
    assert any(x["kind"] == "secret" for x in r["problems"])
    assert tok in open(p).read()


def test_safe_autofixes():
    p = _w("f.sh", "#!/bin/bash\r\necho hi", "w")
    r = tcell.check(p, heal=True)
    raw = open(p, "rb").read()
    assert b"\r\n" not in raw and raw.endswith(b"\n") and os.access(p, os.X_OK)
    assert r["ok"] and len(r["actions"]) == 3


def test_antibodies_remember_repeated_breaks():
    for i in range(3):
        p = _w("g%d.py" % i, "def x(:\n")
        tcell.check(p)
    top = tcell.antibodies()
    assert top and top[0]["times"] >= 3


def test_sense_socket_state():
    st = json.load(open(tcell.STATE))
    assert st["checked"] > 0 and "heat" in st and st["last_event"]


def test_successful_heal_reports_ok():
    p = _w("h.py", "x = 2\n")
    tcell.check(p)
    _w("h.py", "x = (\n")
    r = tcell.check(p, heal=True)
    assert r["ok"] is True and r["healed"] and r["was_broken"]
