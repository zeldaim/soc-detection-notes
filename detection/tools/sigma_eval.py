#!/usr/bin/env python3
r"""Wazuh 로 들어온 Windows 이벤트에 Sigma 룰을 직접 적용하는 작은 판정기.

범용 Sigma 엔진이 아니다. detection/rules/sigma 의 룰에 필요한 만큼만 지원한다.
  수정자   contains · startswith · endswith · re · all (값 비교는 Sigma 규칙대로 대소문자 무시, re 는 그대로)
  조건     and · or · not · 괄호 · `1 of x*` · `all of x*` · `1 of them`
  상관     event_count + group-by + timespan(s/m/h) + gte/gt
  logsource  process_creation(Sysmon 1) · process_access(10) · registry_set(13) · pipe_created(17/18)
             service: security / system (채널)

입력: Wazuh 이벤트 JSON 한 줄 — archives.json · alerts.json 줄(data.win) 또는 에이전트 원본({"win": ...}).
필드: win.eventdata.commandLine → CommandLine 처럼 첫 글자만 대문자로 바꾼다.
      win.system.eventID → EventID, channel → Channel, providerName → Provider_Name.
주의: Wazuh 매니저는 값을 한 번 더 JSON 이스케이프한다 (\\ → \\\\, " → \\") — winevtchannel.c:134, wazuh_format.py.
      detection/T1547-persistence 에서 확인한 동작. 여기서는 \\ → \ 로 되돌린 뒤 비교한다.

  python sigma_eval.py scan <events.jsonl|archives.json> [--rules DIR]   # 룰별 발동 수 (기준선 오탐 측정)
"""
import argparse
import fnmatch
import glob
import json
import os
import re
import sys
from collections import defaultdict, deque
from datetime import datetime

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wazuh_format import raw_value  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.normpath(os.path.join(HERE, "..", "rules", "sigma"))

SYSMON = "Microsoft-Windows-Sysmon/Operational"
CATEGORY = {
    "process_creation": (SYSMON, {"1"}),
    "process_access": (SYSMON, {"10"}),
    "registry_set": (SYSMON, {"13"}),
    "pipe_created": (SYSMON, {"17", "18"}),
}
SERVICE = {"security": "Security", "system": "System"}
MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "windash"}
# Sigma `windash` (pySigma SigmaWindowsDashModifier): a '-' or '/' that starts a word (\B[-/]\b) may be written as
# - / – — ―  on Windows. The value becomes a regex with those five alternatives at each such position.
WINDASH = "(?:-|/|\u2013|\u2014|\u2015)"


def _windash_re(value):
    parts, last = [], 0
    for m in re.finditer(r"\B[-/]\b", value):
        parts += [re.escape(value[last:m.start()]), WINDASH]
        last = m.end()
    return "".join(parts) + re.escape(value[last:])


# ---------------------------------------------------------------- 이벤트
def normalize(raw):
    """Wazuh JSON 한 줄 → (평평한 Sigma 필드 dict, 시각) . Windows 이벤트가 아니면 None."""
    win = raw.get("win") or (raw.get("data") or {}).get("win")
    if not win:
        return None
    sysd, ed = win.get("system") or {}, win.get("eventdata") or {}
    ev = {}
    for k, v in ed.items():
        ev[k[:1].upper() + k[1:]] = raw_value(v)        # Wazuh JSON-escapes values (\\ and \"); Sigma expects raw
    ev["EventID"] = str(sysd.get("eventID", ""))
    ev["Channel"] = sysd.get("channel", "")
    ev["Provider_Name"] = sysd.get("providerName", "")
    ev["Computer"] = sysd.get("computer", "")
    return ev, _parse_time(sysd.get("systemTime") or raw.get("timestamp") or "")


def _parse_time(ts):
    """'2026-04-27T03:24:39.2284368Z' 같은 Windows 시각(소수 7자리)도 받는다. 시간대는 버린다(같은 출처끼리만 비교)."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", ts)
    if not m:
        return None
    t = datetime.fromisoformat(m.group(1))
    return t.replace(microsecond=int((m.group(2) or "0")[:6].ljust(6, "0")))


# ---------------------------------------------------------------- 룰
class Rule:
    def __init__(self, path, doc):
        self.path, self.doc = path, doc
        self.stem = os.path.splitext(os.path.basename(path))[0]
        self.title = doc.get("title", "")
        self.name = doc.get("name")
        self.level = doc.get("level", "")
        self.tags = [t for t in doc.get("tags", []) if re.match(r"attack\.t\d", t)]
        self.correlation = doc.get("correlation")
        self.detection = doc.get("detection") or {}
        self.logsource = doc.get("logsource") or {}

    def problems(self):
        """이 판정기가 정확히 평가할 수 없는 부분 목록 (빈 목록이면 평가 가능).
        지원하지 않는 기능을 조용히 무시하면 틀린 결과가 나오므로 (예: base64offset 를 무시하고 그냥 contains 로 비교) 먼저 걸러 낸다."""
        out = []
        if self.correlation:
            if self.correlation.get("type") != "event_count":
                out.append(f"correlation type '{self.correlation.get('type')}' (only event_count)")
            return out
        ls = self.logsource
        if ls.get("product") not in (None, "windows"):
            out.append(f"logsource product '{ls.get('product')}' (only windows)")
        if ls.get("category") and ls["category"] not in CATEGORY:
            out.append(f"logsource category '{ls['category']}' (supported: {', '.join(CATEGORY)})")
        if ls.get("service") and ls["service"] not in SERVICE:
            out.append(f"logsource service '{ls['service']}' (supported: {', '.join(SERVICE)})")
        if not ls.get("category") and not ls.get("service"):
            out.append("logsource has neither category nor service")
        if "condition" not in self.detection:
            out.append("detection has no condition")
        for name, sel in self.detection.items():
            if name == "condition":
                continue
            for item in (sel if isinstance(sel, list) else [sel]):
                if not isinstance(item, dict):
                    out.append(f"selection '{name}' is a keyword list (not supported)")
                    continue
                for key in item:
                    bad = [m for m in key.split("|")[1:] if m not in MODIFIERS]
                    if bad:
                        out.append(f"modifier(s) {', '.join(bad)} in '{key}'")
        if not out and not isinstance(self.detection["condition"], str):
            out.append("condition is a list (only a single condition string)")
        if not out:
            try:                                    # 조건식 문법을 빈 이벤트로 한 번 해석해 본다
                sels = {k: v for k, v in self.detection.items() if k != "condition"}
                _Cond(self.detection["condition"], sels, {}).parse()
            except Exception as e:                  # noqa: BLE001 — 어떤 해석 실패든 '평가 불가'로 보고
                out.append(f"condition '{self.detection['condition']}' not supported ({type(e).__name__}: {e})")
        return out

    # logsource 가 이 이벤트를 다루는가
    def covers(self, ev):
        cat, svc = self.logsource.get("category"), self.logsource.get("service")
        if cat:
            ch, ids = CATEGORY[cat]
            return ev["Channel"] == ch and ev["EventID"] in ids
        if svc:
            return ev["Channel"] == SERVICE[svc]
        return True

    def match(self, ev):
        if self.correlation or not self.covers(ev):
            return False
        sels = {k: v for k, v in self.detection.items() if k != "condition"}
        return _Cond(self.detection["condition"], sels, ev).parse()


def _cmp(mods, want, got):
    if want is None:                               # Sigma `Field: null` = 필드가 없거나 비어 있음
        return got is None or str(got) == ""
    if got is None:
        return False
    want, got = str(want), str(got)
    if "re" in mods:
        return re.search(want, got) is not None
    if "windash" in mods:
        rx = _windash_re(want)
        rx = ("" if "contains" in mods or "endswith" in mods else "^") + rx + ("" if "contains" in mods or "startswith" in mods else "$")
        return re.search(rx, got, re.I) is not None
    w, g = want.lower(), got.lower()
    if "contains" in mods:
        return w in g
    if "startswith" in mods:
        return g.startswith(w)
    if "endswith" in mods:
        return g.endswith(w)
    if "*" in w or "?" in w:
        return fnmatch.fnmatchcase(g, w)
    return g == w


def _match_sel(sel, ev):
    if isinstance(sel, list):                      # 맵의 목록 = OR
        return any(_match_sel(s, ev) for s in sel)
    for key, want in sel.items():
        field, *mods = key.split("|")
        wants = want if isinstance(want, list) else [want]
        hits = [_cmp(mods, w, ev.get(field)) for w in wants]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


class _Cond:
    """조건식 재귀 하강 파서: or < and < not < 괄호/항."""
    TOK = re.compile(r"\(|\)|1 of [\w*]+|all of [\w*]+|\band\b|\bor\b|\bnot\b|[\w*]+")

    def __init__(self, text, sels, ev):
        self.t, self.i, self.sels, self.ev = self.TOK.findall(text), 0, sels, ev

    def _peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def _next(self):
        self.i += 1
        return self.t[self.i - 1]

    def parse(self):
        v = self._or()
        if self._peek() is not None:
            raise ValueError(f"조건 해석 실패: {' '.join(self.t)}")
        return v

    def _or(self):
        v = self._and()
        while self._peek() == "or":
            self._next()
            v = self._and() or v
        return v

    def _and(self):
        v = self._not()
        while self._peek() == "and":
            self._next()
            r = self._not()
            v = v and r
        return v

    def _not(self):
        if self._peek() == "not":
            self._next()
            return not self._not()
        return self._atom()

    def _atom(self):
        tok = self._next()
        if tok == "(":
            v = self._or()
            self._next()
            return v
        if tok.startswith(("1 of ", "all of ")):
            quant, pat = tok.split(" of ")
            names = [n for n in self.sels if pat == "them" or fnmatch.fnmatchcase(n, pat)]
            res = [_match_sel(self.sels[n], self.ev) for n in names]
            return all(res) if quant == "all" else any(res)
        return _match_sel(self.sels[tok], self.ev)


def load_rules(rules_dir=RULES_DIR):
    rules = []
    for p in sorted(glob.glob(os.path.join(rules_dir, "*.yml"))):
        with open(p, encoding="utf-8") as f:
            rules.append(Rule(p, yaml.safe_load(f)))
    return rules


def _seconds(span):
    n, u = int(span[:-1]), span[-1]
    return n * {"s": 1, "m": 60, "h": 3600}[u]


def run_correlation(rule, rules, events):
    """event_count 상관: 기반 룰에 걸린 이벤트를 group-by 로 묶어 timespan 안 개수를 센다. 걸린 그룹 목록을 돌려준다."""
    c = rule.correlation
    base = [r for r in rules if r.name in c["rules"]]
    span, cond = _seconds(c["timespan"]), c["condition"]
    gte = cond.get("gte", cond.get("gt", 0) + 1 if "gt" in cond else 1)
    windows, fired = defaultdict(deque), []
    for ev, t in events:
        if t is None or not any(b.match(ev) for b in base):
            continue
        key = tuple(ev.get(g, "") for g in c.get("group-by", []))
        q = windows[key]
        q.append(t)
        while (t - q[0]).total_seconds() > span:
            q.popleft()
        if len(q) >= gte:
            fired.append((key, t, len(q)))
            q.clear()                               # 한 번 걸리면 창을 비운다 (Wazuh frequency 와 같게 다시 세기 시작)
    return fired


def read_events(path):
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                n = normalize(json.loads(line))
            except json.JSONDecodeError:
                continue
            if n:
                out.append(n)
    return out


def scan(path, rules_dir):
    rules, events = load_rules(rules_dir), read_events(path)
    print(f"이벤트 {len(events)}개 · 룰 {len(rules)}개")
    for r in rules:
        if r.correlation:
            n = len(run_correlation(r, rules, events))
        elif r.name:                                # 상관 전용 기반 룰은 따로 세지 않는다
            continue
        else:
            n = sum(r.match(ev) for ev, _ in events)
        print(f"{n:6d}  {r.stem}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("events")
    s.add_argument("--rules", default=RULES_DIR)
    a = ap.parse_args()
    if a.cmd == "scan":
        scan(a.events, a.rules)
        sys.exit(0)
