#!/usr/bin/env python3
"""Sigma ↔ Wazuh XML 대조 (로컬, Wazuh 없이).

rules/wazuh/0910-attack_detection_rules.xml 의 <field> 조건을 파이썬 정규식으로 흉내 내서,
같은 테스트 이벤트에 Sigma 판정과 같은 답을 내는지 본다. 목적은 **옮겨 적다 생긴 실수**(정규식 오타, 필터 누락,
역슬래시 두 번 처리 누락)를 잡는 것이다. Wazuh 자체의 룰 체인 동작(if_group 순서, 기본 룰과의 경쟁)은 여기서 보지 않는다 — wazuh_tree_sim.py 가 본다
— 그건 REAL_LOG_RUNBOOK.md 3단계와 ../EXPERIMENTS.md (EXP-02 · EXP-03) 로 확인한다.

  · 이벤트 값은 Wazuh 가 보는 그대로(\\ · \" 이스케이프, wazuh_format.py) 넣는다. Sigma 쪽은 sigma_eval 이 원래 값으로 되돌린 것을 본다.
  · if_group → 부모 조건: sysmon_eventN = Sysmon 채널 + eventID N, adduser = 4720 … (v4.9.0 룰셋 기준)
  · frequency/timeframe/same_field 는 단순 슬라이딩 창으로 흉내 낸다.

  python wazuh_parity.py
"""
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict, deque

from sigma_eval import _parse_time, load_rules, read_events, run_correlation

HERE = os.path.dirname(os.path.abspath(__file__))
XML = os.path.normpath(os.path.join(HERE, "..", "rules", "wazuh", "0910-attack_detection_rules.xml"))
TESTS = os.path.normpath(os.path.join(HERE, "..", "rules", "tests"))
SYSMON = "Microsoft-Windows-Sysmon/Operational"
PARENT = {   # if_group → (채널, eventID 집합 또는 None)
    **{f"sysmon_event{n}": (SYSMON, {str(n)}) for n in range(1, 10)},
    **{f"sysmon_event_{n}": (SYSMON, {str(n)}) for n in range(10, 26)},
    "adduser": ("Security", {"4720", "4722"}),
    "win_group_changed": ("Security", {"4732"}),
    "authentication_failed": ("Security", {"4625"}),
    "authentication_success": ("Security", {"4624", "4769"}),
    "windows": (None, None),
}


def flat(raw):
    win = raw["win"]
    out = {f"win.system.{k}": str(v) for k, v in win["system"].items()}
    out.update({f"win.eventdata.{k}": str(v) for k, v in win["eventdata"].items()})
    return out


def load_xml():
    text = open(XML, encoding="utf-8").read()
    root = ET.fromstring("<root>" + re.sub(r"<!--.*?-->", "", text, flags=re.S) + "</root>")
    rules = []
    for r in root.iter("rule"):
        groups = [g for g in (r.findtext("group") or "").split(",") if g.startswith("sigma_")]
        rules.append({
            "id": r.get("id"), "freq": r.get("frequency"), "timeframe": r.get("timeframe"),
            "if_group": (r.findtext("if_group") or "").split("|") if r.findtext("if_group") else [],
            "if_matched_sid": r.findtext("if_matched_sid"), "same_field": r.findtext("same_field"),
            "fields": [(f.get("name"), f.text, f.get("negate") == "yes") for f in r.findall("field")],
            "sigma": groups[0][len("sigma_"):] if groups else None,
        })
    return rules


def _parent_ok(rule, ev):
    for g in rule["if_group"]:
        ch, ids = PARENT[g]
        if (ch is None or ev.get("win.system.channel") == ch) and (ids is None or ev.get("win.system.eventID") in ids):
            return True
    return False


def match(rule, ev):
    if not _parent_ok(rule, ev):
        return False
    for name, pat, neg in rule["fields"]:
        v = ev.get(name)
        hit = v is not None and re.search(pat, v) is not None
        if v is None and neg:                       # Wazuh: 필드가 없으면 negate 조건도 불충족
            return False
        if hit == neg:
            return False
    return True


def fires(rule, by_id, raws):
    evs = [flat(r) for r in raws]
    if not rule["freq"]:
        return any(match(rule, e) for e in evs)
    base, n, span = by_id[rule["if_matched_sid"]], int(rule["freq"]), int(rule["timeframe"])
    q = defaultdict(deque)
    for e in evs:
        if not match(base, e):
            continue
        t, key = _parse_time(e["win.system.systemTime"]), e.get(rule["same_field"])
        q[key].append(t)
        while (t - q[key][0]).total_seconds() > span:
            q[key].popleft()
        if len(q[key]) >= n:
            return True
    return False


def main():
    xr, sr = load_xml(), load_rules()
    by_id = {r["id"]: r for r in xr}
    sigma_by = {r.stem: r for r in sr}
    mismatches, checked = [], 0
    for x in xr:
        s = sigma_by.get(x["sigma"])
        if s is None or s.name:                     # 상관 기반 룰은 상관 룰 쪽에서 함께 검사
            continue
        paths = set(glob.glob(os.path.join(TESTS, s.stem, "*.jsonl"))) | set(glob.glob(os.path.join(TESTS, "*", "tp_*.jsonl")))
        for p in sorted(paths):
            raws = [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
            evs = read_events(p)
            sig = bool(run_correlation(s, sr, evs)) if s.correlation else any(s.match(e) for e, _ in evs)
            wz = fires(x, by_id, raws)
            checked += 1
            if sig != wz:
                mismatches.append(f"{x['id']} ({s.stem}) {os.path.relpath(p, TESTS)}: sigma={sig} wazuh={wz}")
    print(f"Wazuh 룰 {len(xr)}개 · 대조 {checked}건 · 불일치 {len(mismatches)}건")
    for m in mismatches:
        print("  -", m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
