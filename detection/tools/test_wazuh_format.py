#!/usr/bin/env python3
"""Pin wazuh_format.py to values seen in a REAL Wazuh 4.9 alert from this lab (T1547 part 1, lines 1906 and 2094),
plus the hunt.py / sigma_eval.py edge cases fixed on 2026-12-21.  Run: python test_wazuh_format.py  (or pytest)."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wazuh_format import raw_value, severity, wazuh_value, win_event  # noqa: E402
from sigma_eval import Rule  # noqa: E402

# Raw command line as Windows recorded it (it already contains \" for PowerShell) …
RAW_CMD = (r'powershell "$null = secedit /export /cfg $env:temp/secexport.cfg; $(gc $env:temp/secexport.cfg | '
           r'Select-String \"LSAAnonymousNameLookup\").ToString().Split(\"=\")[1].Trim()"')
# … and the value Wazuh matched rules on, decoded from the real alert JSON ("parentCommandLine").
REAL_CMD = (r'powershell \"$null = secedit /export /cfg $env:temp/secexport.cfg; $(gc $env:temp/secexport.cfg | '
            r'Select-String \\\"LSAAnonymousNameLookup\\\").ToString().Split(\\\"=\\\")[1].Trim()\"')


def test_real_alert_quotes_and_backslashes():
    assert wazuh_value(RAW_CMD) == REAL_CMD
    assert raw_value(REAL_CMD) == RAW_CMD


def test_real_alert_paths_and_severity():
    # line 2094: image "C:\\Windows\\system32\\reg.exe" (decoded), level 4 / keywords 0x8000000000000000 → INFORMATION
    assert wazuh_value(r"C:\Windows\system32\reg.exe") == r"C:\\Windows\\system32\\reg.exe"
    assert severity("4", "0x8000000000000000") == "INFORMATION"


def test_security_audit_severity():
    assert severity("0", "0x8020000000000000") == "AUDIT_SUCCESS"
    assert severity("0", "0x8010000000000000") == "AUDIT_FAILURE"
    assert severity("0", "0x8000000000000000") == "UNKNOWN"


def test_decoder_drops_dash_and_null_and_trims():
    w = win_event({"eventID": "4720", "level": "0", "keywords": "0x8020000000000000"},
                  {"PrivilegeList": "-", "SidHistory": "(NULL)", "TargetUserName": "zen  ", "Empty": ""})["win"]
    assert w["eventdata"] == {"targetUserName": "zen"}
    assert w["system"]["severityValue"] == "AUDIT_SUCCESS"


def test_agent_newlines_become_spaces():
    assert wazuh_value("a\r\nb:\t\tc") == "a  b:  c"


def _rule(doc):
    p = os.path.join(tempfile.mkdtemp(), "r.yml")
    return Rule(p, doc)


def test_unsupported_sigma_is_reported_not_ignored():
    base = {"logsource": {"product": "windows", "category": "process_creation"}}
    assert _rule({**base, "detection": {"s": {"CommandLine|base64offset|contains": "x"}, "condition": "s"}}).problems()
    assert _rule({"logsource": {"product": "linux", "category": "process_creation"},
                  "detection": {"s": {"Image": "x"}, "condition": "s"}}).problems()
    assert _rule({**base, "detection": {"s": {"Image": "x"}, "condition": "s | count() > 5"}}).problems()
    assert not _rule({**base, "detection": {"s": {"Image|endswith": "x"}, "condition": "s"}}).problems()


def test_sigma_null_means_missing_or_empty():
    r = _rule({"logsource": {"product": "windows", "category": "process_creation"},
               "detection": {"s": {"Image|endswith": "\\a.exe"}, "f": {"ParentImage": None}, "condition": "s and not f"}})
    ev = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "1", "Image": "C:\\a.exe"}
    assert r.match({**ev, "ParentImage": "C:\\p.exe"})
    assert not r.match(ev)


def test_windash_matches_pysigma_semantics():
    """Sigma `windash`: a '-' or '/' starting a word may be - / en-dash / em-dash / horizontal bar (pySigma \\B[-/]\\b).
    en-dash / '/' forms were checked to run on Windows 11 PowerShell 5.1 and 7 (detection/embeddings)."""
    from sigma_eval import _cmp
    m = ["contains", "windash"]
    for got in ("powershell -enc x", "powershell /enc x", "powershell \u2013enc x", "powershell \u2014enc x", "powershell \u2015enc x"):
        assert _cmp(m, " -enc ", got + " "), got
    assert _cmp(m, "-param-name", "x \u2013param-name")           # only the word-start dash expands …
    assert not _cmp(m, "-param-name", "x -param/name")              # … the inner one stays literal
    assert not _cmp(m, "a-b", "xa/b")                               # a dash inside a word is not a switch
    assert _cmp(["windash"], "-e", "-E") and not _cmp(["windash"], "-e", "x -e")   # exact match, case-insensitive
    assert _rule({"title": "t", "logsource": {"product": "windows", "category": "process_creation"},
                  "detection": {"s": {"CommandLine|contains|windash": " -enc "}, "condition": "s"}}).problems() == []


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except AssertionError as e:
                fails += 1
                print("FAIL", name, e)
    sys.exit(1 if fails else 0)
