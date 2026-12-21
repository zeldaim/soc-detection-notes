#!/usr/bin/env python3
r"""Which rule ID would a real Wazuh 4.9.0 manager alert with? — without a manager.

Rebuilds analysisd's rule tree from the stock v4.9.0 ruleset (4,481 rules) + our XML, pushes every test event through it
in Wazuh's order, and reports events where **our rule matches on its own but a different rule wins**. That is the failure
`wazuh_parity.py` cannot see, because parity evaluates each rule alone.

  python wazuh_tree_sim.py            # downloads the stock ruleset once into .wazuh_ruleset_v4.9.0/ (≈ 170 files)
  python wazuh_tree_sim.py --verbose  # also list events that are not targets of the rule (other events in the same file)

Exit 1 if a rule loses to another rule and the pair is not documented in known_overlaps.json.

Semantics — each line is from the v4.9.0 source, read, not guessed:
  load order        ruleset/rules/*.xml by name, then etc/rules (ours)
  if_sid "a,b"      child of rule a and of rule b                                          rules_list.c OS_AddChild
  if_group g        child of EVERY rule whose group string contains g — case-insensitive SUBSTRING, '|' = or
                                                                                             _AddtoRule + OS_WordMatch
  if_matched_sid    without if_sid/if_group → treated as if_sid                              rules.c (~1666)
  sibling order     inserted before the first sibling with a LOWER level; equal level → load order   _OS_AddRule
  evaluation        children tried in list order, first match wins, one alert per event     rules.c OS_CheckIfRuleMatch
  level 0 result    no alert                                                                 analysisd.c
  <field> osregex   case-insensitive; \. = any char, bare . literal; \w=[A-Za-z0-9] \d \s=' ' \p=punct  os_regex_compile.c
  <match>           case-insensitive substring, ^ $ anchors, | alternatives (against the event JSON)
  values            as the manager decodes them (wazuh_format.py): JSON-escaped, severityValue, '-' dropped

Not simulated (reported, never silently assumed): frequency / if_matched_* correlation, <user>, <srcip>, <list>, <time>,
if_fts, win.system.message. Rules using them are treated as not matching and listed at the end.
"""
import argparse
import glob
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.normpath(os.path.join(HERE, "..", "rules", "tests"))
OURS = os.path.normpath(os.path.join(HERE, "..", "rules", "wazuh", "0910-attack_detection_rules.xml"))
STOCK = os.path.join(HERE, ".wazuh_ruleset_v4.9.0")
KNOWN = os.path.join(HERE, "known_overlaps.json")
TAG = "v4.9.0"


# ------------------------------------------------------------------ stock ruleset
def fetch_stock():
    if os.path.isdir(STOCK) and len(glob.glob(os.path.join(STOCK, "*.xml"))) > 100:
        return
    os.makedirs(STOCK, exist_ok=True)
    api = f"https://api.github.com/repos/wazuh/wazuh/contents/ruleset/rules?ref={TAG}"
    req = urllib.request.Request(api, headers={"Accept": "application/vnd.github+json"})
    if os.environ.get("GITHUB_TOKEN"):                  # CI runners share IPs; unauthenticated API is 60 req/h
        req.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
    names = [x["name"] for x in json.loads(urllib.request.urlopen(req, timeout=60).read()) if x["name"].endswith(".xml")]
    for n in names:
        url = f"https://raw.githubusercontent.com/wazuh/wazuh/{TAG}/ruleset/rules/{n}"
        with open(os.path.join(STOCK, n), "wb") as f:
            f.write(urllib.request.urlopen(url, timeout=60).read())
    print(f"downloaded {len(names)} stock rule files ({TAG})", file=sys.stderr)


# ------------------------------------------------------------------ regex translation
PUNCT = re.escape("()*+,-.:;<=>?[]!\"'#$%&|{}")
CLS = {"d": "[0-9]", "w": "[A-Za-z0-9]", "s": " ", "p": f"[{PUNCT}]", "D": "[^0-9]", "W": "[^A-Za-z0-9]", "S": "[^ ]",
       ".": ".", "t": "\\t", "(": "\\(", ")": "\\)", "\\": "\\\\", "$": "\\$", "|": "\\|", "<": "<"}


def osregex(p):
    out, i = [], 0
    while i < len(p):
        c = p[i]
        if c == "\\" and i + 1 < len(p):
            tok = CLS.get(p[i + 1])
            if tok is None:
                raise ValueError(f"bad osregex escape \\{p[i + 1]}")
            i += 2
            if i < len(p) and p[i] in "+*" and p[i - 1] not in "()\\$|<":
                tok += p[i]
                i += 1
            out.append(tok)
            continue
        out.append(c if c in "^$|()" else re.escape(c))
        i += 1
    return re.compile("".join(out), re.I | re.S)


def osmatch(p):
    alts = []
    for a in p.split("|"):
        pre, suf = a.startswith("^"), a.endswith("$") and len(a) > 1
        core = a[1 if pre else 0: -1 if suf else None]
        alts.append(("^" if pre else "") + re.escape(core) + ("$" if suf else ""))
    return re.compile("|".join(alts), re.I | re.S)


def pcre2(p):
    return re.compile(p.replace("(*UTF)", "").replace(r"\N{U+202E}", "\u202e"))


# ------------------------------------------------------------------ rule loading
SKIP_TAGS = {"description", "group", "options", "mitre", "info", "if_sid", "if_group", "if_matched_sid",
             "if_matched_group", "if_level", "same_source_ip", "same_field", "same_srcip", "category", "list_disabled"}


def parse(path, custom):
    txt = open(path, encoding="utf-8", errors="replace").read()
    txt = re.sub(r"<!--.*?-->", "", txt, flags=re.S)
    txt = re.sub(r"<\?xml[^>]*\?>", "", txt)
    txt = re.sub(r"\\<(?!/[A-Za-z_]+>)", r"\\&lt;", txt)          # Wazuh tolerates \< inside regex text
    txt = re.sub(r"&(?!amp;|lt;|gt;|quot;|apos;)", "&amp;", txt)
    root = ET.fromstring("<root>" + txt + "</root>")
    out = []
    for g in root.iter("group"):
        for r in g.findall("rule"):
            rule = {"id": int(r.get("id")), "level": int(r.get("level", 0)), "file": os.path.basename(path),
                    "custom": custom, "children": [], "tests": [], "unsup": [],
                    "context": bool(r.get("frequency")) or r.find("if_matched_sid") is not None
                    or r.find("if_matched_group") is not None,
                    "if_sid": (r.findtext("if_sid") or "").strip(), "if_group": (r.findtext("if_group") or "").strip(),
                    "if_matched_sid": (r.findtext("if_matched_sid") or "").strip(),
                    "if_matched_group": (r.findtext("if_matched_group") or "").strip(),
                    "group": (g.get("name") or "") + ",".join(x.text or "" for x in r.findall("group")),
                    "desc": (r.findtext("description") or "").strip(), "overwrite": r.get("overwrite") == "yes"}
            for e in r:
                try:
                    if e.tag == "field":
                        rx = pcre2(e.text or "") if e.get("type") == "pcre2" else osregex(e.text or "")
                        rule["tests"].append(("field", e.get("name"), rx, e.get("negate") == "yes"))
                    elif e.tag in ("match", "regex"):
                        t = e.text or ""
                        rx = pcre2(t) if e.get("type") == "pcre2" else (osmatch(t) if e.tag == "match" else osregex(t))
                        rule["tests"].append(("full", None, rx, e.get("negate") == "yes"))
                    elif e.tag == "decoded_as":
                        if (e.text or "").strip() != "windows_eventchannel":
                            rule["tests"].append(("never", None, None, False))
                    elif e.tag not in SKIP_TAGS:
                        rule["unsup"].append(e.tag)
                except (re.error, ValueError) as ex:
                    rule["unsup"].append(f"{e.tag}: {ex}")
            out.append(rule)
    return out


def insert(children, rule):
    for i, c in enumerate(children):
        if rule["level"] > c["level"]:
            children.insert(i, rule)
            return
    children.append(rule)


def build():
    byid, allnodes = {}, []

    def add(rule):
        if rule["overwrite"] and rule["id"] in byid:      # overwrite replaces conditions/level in place
            old = byid[rule["id"]]
            for k in ("level", "tests", "unsup", "context", "desc"):
                old[k] = rule[k]
            return
        byid[rule["id"]] = rule
        allnodes.append(rule)
        sid = rule["if_sid"] or (rule["if_matched_sid"] if not rule["if_group"] else "")
        grp = rule["if_group"] or (rule["if_matched_group"] if not sid else "")
        if sid:
            for s in re.findall(r"\d+", sid):
                p = byid.get(int(s))
                if p is not None and p is not rule:
                    insert(p["children"], rule)
        elif grp:
            pats = [x.lower() for x in grp.split("|") if x]
            for n in allnodes:
                if n is not rule and any(x in n["group"].lower() for x in pats):
                    insert(n["children"], rule)

    for f in sorted(glob.glob(os.path.join(STOCK, "*.xml"))):
        for r in parse(f, False):
            add(r)
    ours = parse(OURS, True)
    for r in ours:
        add(r)
    return byid, ours


# ------------------------------------------------------------------ evaluation
def flat(raw):
    win = raw.get("win") or raw["data"]["win"]
    return {f"win.{s}.{k}": str(v) for s in ("system", "eventdata") for k, v in (win.get(s) or {}).items()}, \
        json.dumps(win, ensure_ascii=False)


def ok(rule, ev, full, unsup):
    if rule["context"] or rule["unsup"]:
        unsup.add((rule["id"], "correlation (frequency/if_matched)" if rule["context"] else ", ".join(rule["unsup"])))
        return False
    for kind, name, rx, neg in rule["tests"]:
        if kind == "never":
            return False
        v = ev.get(name) if kind == "field" else full
        if v is None:
            return False
        if (rx.search(v) is not None) == neg:
            return False
    return True


def descend(node, ev, full, path, unsup):
    if not ok(node, ev, full, unsup):
        return None
    path.append(node["id"])
    for ch in node["children"]:
        r = descend(ch, ev, full, path, unsup)
        if r is not None:
            return r
    return node


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    fetch_stock()
    byid, ours = build()
    known = {(int(k["ours"]), int(k["wins"])): k for k in json.load(open(KNOWN, encoding="utf-8"))} if os.path.exists(KNOWN) else {}
    stem2id = {}
    for r in ours:
        g = [x for x in r["group"].split(",") if x.startswith("sigma_")]
        if g:
            stem2id[g[0][len("sigma_"):]] = r["id"]
    start = byid[60000]
    n = {"tp": 0, "won": 0, "lost": 0, "lost_known": 0, "not_target": 0, "corr": 0, "tn": 0, "tn_fired": 0}
    lost, unsup_all = [], {}
    for d in sorted(glob.glob(os.path.join(TESTS, "*"))):
        stem = os.path.basename(d)
        if stem not in stem2id:
            continue
        want = byid[stem2id[stem]]
        for f in sorted(glob.glob(os.path.join(d, "*.jsonl"))):
            kind = os.path.basename(f).split("_")[0]
            for i, line in enumerate(open(f, encoding="utf-8"), 1):
                if not line.strip():
                    continue
                ev, full = flat(json.loads(line))
                path, unsup = [], set()
                fin = descend(start, ev, full, path, unsup)
                for u in unsup:
                    unsup_all[u] = unsup_all.get(u, 0) + 1
                fid = fin["id"] if fin else None
                if kind == "tn":
                    n["tn"] += 1
                    n["tn_fired"] += fid == want["id"]
                    continue
                n["tp"] += 1
                if fid == want["id"]:
                    n["won"] += 1
                elif want["context"]:
                    n["corr"] += 1
                elif not ok(want, ev, full, set()):
                    n["not_target"] += 1
                    if a.verbose:
                        print(f"  (not a target) {stem} {os.path.basename(f)}:{i} → {fid}")
                else:
                    k = known.get((want["id"], fid))
                    n["lost_known" if k else "lost"] += 1
                    lost.append((stem, os.path.basename(f), i, want, fin, path, k))
    print(f"Wazuh {TAG} rule tree: {len(byid)} rules ({len(ours)} ours)\n")
    for stem, f, i, want, fin, path, k in lost:
        tag = "known " if k else "LOST  "
        print(f"{tag}{stem} {f}:{i}  our {want['id']} (L{want['level']}) matches, but {fin['id']} (L{fin['level']}, "
              f"{fin['file']}) alerts: \"{fin['desc'][:70]}\"   path {'>'.join(map(str, path))}")
        if k:
            print(f"       documented: {k['why']}")
    print(f"\ntp events {n['tp']}: our rule alerts {n['won']} · loses to another rule {n['lost']} (+{n['lost_known']} documented)"
          f" · not a target of the rule {n['not_target']} · correlation, not simulated {n['corr']}")
    print(f"tn events {n['tn']}: our rule alerts {n['tn_fired']}")
    if unsup_all:
        print("\nrules met on the way that were NOT simulated (treated as not matching):")
        for (rid, why), c in sorted(unsup_all.items(), key=lambda x: -x[1]):
            print(f"  {rid} L{byid[rid]['level']} [{byid[rid]['file']}] {why}  — {c} events")
    sys.exit(1 if n["lost"] or n["tn_fired"] else 0)


if __name__ == "__main__":
    main()
