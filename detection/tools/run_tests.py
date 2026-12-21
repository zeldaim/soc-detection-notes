#!/usr/bin/env python3
"""Sigma 룰 테스트 러너.

  1) 룰마다 tests/<룰>/tp_* 는 걸려야, tn_* 는 걸리지 않아야 한다.
  2) 교차 검사: 모든 테스트 파일을 모든 룰에 돌려, 다른 룰의 tp 가 이 룰에도 걸리는지(중복 탐지) 표시한다 — 실패는 아님.
  3) 결과를 rules/TEST_RESULTS.md 에 쓴다. 실패가 하나라도 있으면 종료 코드 1.

  python run_tests.py [--no-write]
"""
import argparse
import glob
import os
import sys
from collections import Counter

from sigma_eval import RULES_DIR, load_rules, read_events, run_correlation

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.normpath(os.path.join(HERE, "..", "rules", "tests"))
OUT = os.path.normpath(os.path.join(HERE, "..", "rules", "TEST_RESULTS.md"))


def fires(rule, rules, events):
    if rule.correlation:
        return bool(run_correlation(rule, rules, events))
    return any(rule.match(ev) for ev, _ in events)


def main():
    sys.stdout.reconfigure(encoding="utf-8")          # Windows 콘솔(cp949)에서 '—' 출력 시 UnicodeEncodeError 방지
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-write", action="store_true")
    a = ap.parse_args()

    rules = load_rules(RULES_DIR)
    detect = [r for r in rules if not r.name]               # 상관 전용 기반 룰 제외
    files = {r.stem: sorted(glob.glob(os.path.join(TESTS, r.stem, "*.jsonl"))) for r in detect}
    cache = {p: read_events(p) for fs in files.values() for p in fs}

    rows, failures, overlaps = [], [], []
    for r in detect:
        c = Counter()
        for p in files[r.stem]:
            name = os.path.basename(p)
            kind, src = name.split("_")[0], name.split("_")[1]
            ok = fires(r, rules, cache[p]) == (kind == "tp")
            c[(kind, src, ok)] += 1
            if not ok:
                failures.append(f"{r.stem}/{name}: {'안 걸림' if kind == 'tp' else '오탐'}")
        for other, fs in files.items():
            if other == r.stem:
                continue
            for p in fs:
                if os.path.basename(p).startswith("tp_") and fires(r, rules, cache[p]):
                    overlaps.append(f"{r.stem} ← {other}/{os.path.basename(p)}")

        def cell(kind):
            tot = sum(v for (k, _, _), v in c.items() if k == kind)
            good = sum(v for (k, _, ok), v in c.items() if k == kind and ok)
            real = sum(v for (k, s, _), v in c.items() if k == kind and s == "real")
            pub = sum(v for (k, s, _), v in c.items() if k == kind and s == "pub")
            pub_ok = sum(v for (k, s, ok), v in c.items() if k == kind and s == "pub" and ok)
            extra = (f" (real {real})" if real else "") + (f" (공개 실로그 {pub_ok}/{pub})" if pub else "")
            return f"{good}/{tot}" + extra

        tech = ", ".join(t.replace("attack.", "").upper() for t in r.tags)
        rows.append(f"| {tech} | {r.title} | {r.level} | {cell('tp')} | {cell('tn')} |")

    tp_real = sum(1 for fs in files.values() for p in fs if os.path.basename(p).startswith("tp_real"))
    tp_pub = sum(1 for fs in files.values() for p in fs if os.path.basename(p).startswith("tp_pub"))
    lines = [
        "# 테스트 결과",
        "",
        "`python detection/tools/run_tests.py` 가 쓴 파일 — 손으로 고치지 않는다.",
        "",
        f"- 룰 {len(detect)}개 · 테스트 파일 {len(cache)}개 (실제 랩 로그 tp {tp_real}개 · 타인의 공개 실로그 tp {tp_pub}개, 나머지는 합성)",
        f"- 실패 {len(failures)}건",
        "- **합성 이벤트로 통과한 것은 '룰 논리가 의도대로 쓰였다'는 뜻이지 '실제 공격을 잡는다'는 뜻이 아니다.**"
        " 실제 재현 로그(tp_real)가 있는 룰만 탐지가 확인된 것으로 본다.",
        "",
        "| ATT&CK | 룰 | 레벨 | 탐지(tp) | 오탐 없음(tn) |",
        "|---|---|---|---|---|",
        *rows,
        "",
        "## 실패",
        "",
        *(f"- {f}" for f in failures or ["없음"]),
        "",
        "## 룰 간 중복 탐지 (다른 룰의 공격 이벤트에도 걸림 — 실패 아님, 경보 묶기 대상)",
        "",
        *(f"- {o}" for o in overlaps or ["없음"]),
        "",
    ]
    text = "\n".join(lines)
    print(text)
    if not a.no_write:
        with open(OUT, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
