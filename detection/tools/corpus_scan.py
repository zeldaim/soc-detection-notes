#!/usr/bin/env python3
"""공개 evtx 코퍼스 전체에 룰 19개를 돌려서 어떤 파일 · 이벤트에 어떤 룰이 걸리는지 본다 (EVTX-ATTACK-SAMPLES, 278개 파일).

  python corpus_scan.py            # 결과: tools/.evtx_cache/corpus_hits.json + 표 출력
파일 이름은 데이터셋 작성자가 붙인 공격 설명이다. 이름의 기법과 걸린 룰이 같으면 '실제 공격 로그를 잡은' 것, 다르면 검토 대상(오탐 또는 다른 기법의 겹침)이다.
이 판정은 Sigma 판정기(sigma_eval.py)로 한 것이고, Wazuh 에이전트 → 매니저 경로는 거치지 않았다 (검증 5단계는 별개).
"""
import collections, json, sys, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_public_evtx import CACHE, download, records, to_wazuh   # noqa: E402
from sigma_eval import RULES_DIR, load_rules, normalize            # noqa: E402
from run_tests import fires                                         # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
CACHE.mkdir(exist_ok=True)
tree = CACHE / "tree.json"
if not tree.exists():
    tree.write_bytes(urllib.request.urlopen("https://api.github.com/repos/sbousseaden/EVTX-ATTACK-SAMPLES/git/trees/master?recursive=1", timeout=60).read())
files = sorted(t["path"] for t in json.loads(tree.read_text(encoding="utf-8"))["tree"] if t["path"].lower().endswith(".evtx"))

rules = load_rules(RULES_DIR)
detect = [r for r in rules if not r.name]
hits = collections.defaultdict(lambda: collections.defaultdict(lambda: {"n": 0, "sample": ""}))
chan = collections.Counter()
fail = []
for i, rel in enumerate(files, 1):
    try:
        evs = []
        for rec in records(download(rel)):
            n = normalize(to_wazuh(rec))
            if n:
                evs.append(n); chan[n[0]["Channel"]] += 1
    except Exception as e:                      # 손상된 evtx 등
        fail.append((rel, str(e)[:80])); continue
    for r in detect:
        if r.correlation:
            if fires(r, rules, evs):
                hits[r.stem][rel]["n"] += 1
            continue
        for ev, _ in evs:
            if r.match(ev):
                h = hits[r.stem][rel]; h["n"] += 1
                h["sample"] = h["sample"] or (ev.get("CommandLine") or ev.get("TargetObject") or ev.get("TargetImage") or ev.get("PipeName") or ev.get("ImagePath") or ev.get("TargetUserName") or "")[:110]
    if i % 40 == 0:
        print(f"  {i}/{len(files)} 파일", flush=True)

(CACHE / "corpus_hits.json").write_text(json.dumps({k: v for k, v in hits.items()}, ensure_ascii=False, indent=1), encoding="utf-8")
tot = sum(chan.values())
print(f"\n파일 {len(files)}개 (읽기 실패 {len(fail)}), 이벤트 {tot}건. 채널 상위:", dict(chan.most_common(6)))
print(f"\n{'룰':46} 걸린 파일 수")
for r in detect:
    h = hits.get(r.stem, {})
    print(f"{r.stem:46} {len(h):3}")
    for rel, v in sorted(h.items(), key=lambda kv: -kv[1]['n'])[:4]:
        print(f"      {v['n']:4}건  {rel.split('/')[-1][:58]:58} {v['sample'][:70]}")
for rel, why in fail[:5]: print("읽기 실패:", rel, why)
