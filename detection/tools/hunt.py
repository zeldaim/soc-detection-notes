#!/usr/bin/env python3
"""Run the 18 ATT&CK Sigma rules in this repo against YOUR Windows logs — no SIEM, no Wazuh needed.

  python hunt.py Security.evtx Sysmon.evtx           # raw .evtx files (needs: pip install evtx)
  python hunt.py C:\\logs\\                          # every .evtx / .json / .jsonl under a folder
  python hunt.py archives.json                       # Wazuh archives.json / alerts.json lines
  python hunt.py logs/ --json > hits.json            # machine-readable output
  python hunt.py logs/ --rules my_sigma_rules/       # your own rules (same subset of Sigma, see sigma_eval.py)

Exit code: 0 = no hits, 1 = at least one rule fired, 2 = usage error. Handy in scripts and CI.

The evaluator is a small, dependency-light subset of Sigma (see sigma_eval.py) — not a full Sigma backend.
A hit here means "the Sigma logic matches"; it does not prove that the Wazuh XML version fires in a live
manager (see detection/EXPERIMENTS.md, EXP-02/03).
"""
import argparse
import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sigma_eval import RULES_DIR, load_rules, normalize, read_events, run_correlation  # noqa: E402

SHOW = ("Image", "CommandLine", "ParentImage", "TargetObject", "Details", "SourceImage", "TargetImage",
        "GrantedAccess", "PipeName", "ImagePath", "ServiceName", "TargetUserName", "IpAddress")


def load_evtx(path):
    try:
        from fetch_public_evtx import records, to_wazuh
    except ImportError:
        print("reading .evtx needs the 'evtx' package:  pip install evtx", file=sys.stderr)
        sys.exit(2)
    out = []
    for rec in records(path):
        n = normalize(to_wazuh(rec))
        if n:
            out.append(n)
    return out


def collect(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in sorted(names) if n.lower().endswith((".evtx", ".json", ".jsonl"))]
        elif os.path.isfile(p):
            files.append(p)
        else:
            print(f"not found: {p}", file=sys.stderr)
            sys.exit(2)
    return files


def brief(ev):
    return {k: ev[k][:200] for k in SHOW if ev.get(k)} | {"EventID": ev["EventID"], "Computer": ev.get("Computer", "")}


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    ap = argparse.ArgumentParser(description="Run this repo's ATT&CK Sigma rules against Windows logs (.evtx or Wazuh JSON).")
    ap.add_argument("paths", nargs="+", help=".evtx / archives.json / .jsonl files or folders")
    ap.add_argument("--rules", default=RULES_DIR, help="folder of Sigma rules (default: this repo's 18 rules)")
    ap.add_argument("--max", type=int, default=3, help="sample events to print per rule (default 3)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a table")
    a = ap.parse_args()

    rules = load_rules(a.rules)
    n_detect = sum(1 for r in rules if not r.name)
    hits, total = {}, 0
    for f in collect(a.paths):
        events = load_evtx(f) if f.lower().endswith(".evtx") else read_events(f)
        events.sort(key=lambda e: e[1] or datetime.min)          # correlation rules need time order
        total += len(events)
        for r in rules:
            if r.name:                                            # base rule used only by a correlation rule
                continue
            if r.correlation:
                found = [{"group": dict(zip(r.correlation.get("group-by", []), k)), "time": str(t), "count": n}
                         for k, t, n in run_correlation(r, rules, events)]
            else:
                found = [brief(ev) | {"time": str(t)} for ev, t in events if r.match(ev)]
            if found:
                h = hits.setdefault(r.stem, {"title": r.title, "level": r.level, "attack": r.tags, "count": 0, "samples": []})
                h["count"] += len(found)
                h["samples"] += [s | {"file": os.path.basename(f)} for s in found][: max(0, a.max - len(h["samples"]))]

    if a.json:
        print(json.dumps({"events": total, "rules": n_detect, "hits": hits}, ensure_ascii=False, indent=1))
    else:
        print(f"{total} events scanned · {n_detect} rules · {len(hits)} rules fired\n")
        for stem, h in sorted(hits.items(), key=lambda x: -x[1]["count"]):
            print(f"[{h['level']:>8}] {h['count']:5d}  {h['title']}  ({', '.join(t.split('.', 1)[1].upper() for t in h['attack'])})")
            for s in h["samples"]:
                s = {k: v for k, v in s.items() if k not in ("Computer",)}
                print("              " + json.dumps(s, ensure_ascii=False)[:300])
        if not hits:
            print("no rule fired.")
    sys.exit(1 if hits else 0)


if __name__ == "__main__":
    main()
