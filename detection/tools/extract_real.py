#!/usr/bin/env python3
"""랩에서 실제로 재현한 이벤트를 archives.json 에서 뽑아 테스트 파일로 저장한다.

  docker exec single-node-wazuh.manager-1 cat /var/ossec/logs/archives/archives.json > archives.json
  python extract_real.py archives.json --rule T1490_shadow_copy_deletion --kind tp --grep "vssadmin" [--since 2026-11-23T10:00]

· --grep 은 이벤트 원문(JSON 문자열)에서 찾는 문자열 — 재현할 때 명령줄에 넣은 표식(예: ZEN-T1490)을 쓰면 정확하다.
· 저장은 {"win": ...} 부분만 (에이전트 이름·IP 같은 랩 정보를 빼려고). 다음 번호의 tp_real_NN / tn_real_NN 으로 쓴다.
· 상관 룰(브루트포스)은 걸린 이벤트를 모두 한 파일에 순서대로 넣는다.
"""
import argparse
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.normpath(os.path.join(HERE, "..", "rules", "tests"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("archives")
    ap.add_argument("--rule", required=True)
    ap.add_argument("--kind", choices=["tp", "tn"], required=True)
    ap.add_argument("--grep", required=True)
    ap.add_argument("--since", default="")
    ap.add_argument("--max", type=int, default=50)
    a = ap.parse_args()

    out = []
    with open(a.archives, encoding="utf-8", errors="replace") as f:
        for line in f:
            if a.grep.lower() not in line.lower():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            win = rec.get("win") or (rec.get("data") or {}).get("win")
            if not win or (a.since and rec.get("timestamp", "") < a.since):
                continue
            out.append({"win": win})
            if len(out) >= a.max:
                break
    if not out:
        raise SystemExit("찾은 이벤트 없음 — --grep 문자열과 archives 설정(logall_json yes)을 확인")
    d = os.path.join(TESTS, a.rule)
    os.makedirs(d, exist_ok=True)
    n = len(glob.glob(os.path.join(d, f"{a.kind}_real_*.jsonl"))) + 1
    path = os.path.join(d, f"{a.kind}_real_{n:02d}.jsonl")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in out)
    print(f"{len(out)}개 이벤트 → {path}")


if __name__ == "__main__":
    main()
