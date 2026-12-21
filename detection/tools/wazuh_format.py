#!/usr/bin/env python3
r"""Reproduce what a Wazuh 4.9 manager's `win.*` fields look like for a Windows event, from the raw values.

Every step is taken from the v4.9.0 source, not guessed:

  agent  src/logcollector/src/logcollector.c  win_format_event_string()
         '\n' and '\r' become ' ', and tabs right after '\n' / '\r' / ':' become spaces
  agent  read_win_event_channel.c             {"Message": …, "Event": "<xml>"} → cJSON_PrintUnformatted → manager
  mgr    src/analysisd/decoders/winevtchannel.c:134
         event = cJSON_PrintUnformatted(json_received_event)   ← the XML string is JSON-escaped AGAIN
         and only then parsed as XML (os_xml keeps backslashes and entities as they are), so every value ends up
         JSON-escaped once:  \  → \\     "  → \"     control chars → \n \t \uXXXX
  mgr    replace_win_format(…, 0): trailing whitespace removed
  mgr    EventData <Data Name=…> values "-", "(NULL)" and "" are dropped; names get a lower-case first letter
  mgr    severityValue from <Level> and <Keywords> (CRITICAL 1 · ERROR 2 · WARNING 3 · INFORMATION 4 · VERBOSE 5 ·
         0 = AUDIT_FAILURE if keywords & 0x10000000000000, AUDIT_SUCCESS if & 0x20000000000000, else UNKNOWN)

Verified against a real alert from this lab (T1547 part 1, line 1906):  "parentCommandLine":"powershell \\\"$null = …"
→ the value Wazuh matches on is  powershell \"$null = …  (quote escaped, as above).

Not reproduced: win.system.message (needs the provider's message DLL on a Windows host).
"""
import json

SEVERITY = {1: "CRITICAL", 2: "ERROR", 3: "WARNING", 4: "INFORMATION", 5: "VERBOSE"}
AUDIT_FAILURE, AUDIT_SUCCESS = 0x10000000000000, 0x20000000000000


def _agent_format(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c in "\n\r:":
            out.append(" " if c in "\n\r" else c)
            i += 1
            while i < len(s) and s[i] == "\t":
                out.append(" ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _xml_escape(s):
    """EvtRender(EvtRenderEventXml) escapes these in element text; os_xml does not decode them back."""
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def wazuh_value(raw):
    """Raw Windows value → the string Wazuh rules see in win.eventdata.* / win.system.*"""
    s = _agent_format(_xml_escape(str(raw)))
    s = json.dumps(s, ensure_ascii=False)[1:-1]          # cJSON_PrintUnformatted escaping (\\, \", control chars)
    return s.rstrip()


def raw_value(v):
    """Inverse of wazuh_value() for Sigma evaluation (newline → space cannot be undone)."""
    s = str(v)
    try:
        s = json.loads('"' + s + '"')
    except json.JSONDecodeError:                          # not escaped the Wazuh way (e.g. hand-written) → only fix \\
        s = s.replace("\\\\", "\\")
    return s.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


def severity(level, keywords):
    try:
        lv = int(level)
    except (TypeError, ValueError):
        return None
    if lv in SEVERITY:
        return SEVERITY[lv]
    if lv == 0:
        kw = int(str(keywords or "0"), 16)
        if kw & AUDIT_FAILURE:
            return "AUDIT_FAILURE"
        if kw & AUDIT_SUCCESS:
            return "AUDIT_SUCCESS"
    return "UNKNOWN"


def win_event(system, eventdata):
    """system: raw System fields with Wazuh names (providerName, eventID, level, keywords, …); eventdata: raw Data values.
    Returns {"win": {...}} exactly as it appears in archives.json / alerts.json (data.win)."""
    sysd = {k: wazuh_value(v) for k, v in system.items() if v not in (None, "")}
    sev = severity(system.get("level"), system.get("keywords"))
    if sev and "level" in system and "keywords" in system:
        sysd["severityValue"] = sev
    data = {}
    for k, v in eventdata.items():
        if v is None or str(v) in ("-", "(NULL)", ""):
            continue
        val = wazuh_value(v)
        if val:
            data[k[:1].lower() + k[1:]] = val
    out = {"system": sysd}
    if data:
        out["eventdata"] = data
    return {"win": out}
