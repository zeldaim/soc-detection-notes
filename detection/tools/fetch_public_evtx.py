#!/usr/bin/env python3
"""공개 evtx(실제 공격 도구가 남긴 Windows 로그)를 받아 Wazuh 에이전트 JSON 형식의 테스트 파일로 바꾼다.

  python fetch_public_evtx.py scan "Credential Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx"
  python fetch_public_evtx.py build            # public_evtx_manifest.json 대로 tests/<룰>/tp_pub_NN.jsonl 생성

출처: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES (모두 다른 사람이 남긴 로그다. 내 랩의 로그가 아니다).
이 데이터셋에는 라이선스 파일이 보이지 않아 **이벤트 원문은 레포에 올리지 않는다** (tests/**/tp_pub_*.jsonl 은 .gitignore). 목록(manifest)만 올리고 build 로 다시 만든다.
변환: win.system / win.eventdata, 필드 이름은 첫 글자 소문자(UtcTime→utcTime), 값의 역슬래시는 에이전트처럼 두 번 (sigma_eval.py 가 되돌린다).
필요: pip install evtx
"""
import collections, json, os, re, sys, urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent / "rules" / "tests"
CACHE = HERE / ".evtx_cache"
BASE = "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/"
MANIFEST = HERE / "public_evtx_manifest.json"


def download(rel):
    CACHE.mkdir(exist_ok=True)
    dst = CACHE / re.sub(r"[^A-Za-z0-9._-]", "_", rel)
    if not dst.exists():
        url = BASE + urllib.parse.quote(rel)
        dst.write_bytes(urllib.request.urlopen(url, timeout=120).read())
    return dst


def _txt(v):
    if isinstance(v, dict):
        v = v.get("#text", "")
    return "" if v is None else str(v)


def to_wazuh(rec):
    """evtx record → the win.* object a Wazuh 4.9 manager produces (rules see these values). See wazuh_format.py."""
    from wazuh_format import win_event
    ev = rec.get("Event", {})
    s, ed = ev.get("System", {}), ev.get("EventData") or {}
    prov = (s.get("Provider") or {}).get("#attributes", {})
    tc = (s.get("TimeCreated") or {}).get("#attributes", {})
    ex = (s.get("Execution") or {}).get("#attributes", {})
    system = {"providerName": prov.get("Name", ""), "providerGuid": prov.get("Guid", ""),
              "eventSourceName": prov.get("EventSourceName", ""),
              "eventID": _txt(s.get("EventID")), "version": _txt(s.get("Version")), "level": _txt(s.get("Level")),
              "task": _txt(s.get("Task")), "opcode": _txt(s.get("Opcode")), "keywords": _txt(s.get("Keywords")),
              "systemTime": tc.get("SystemTime", ""), "eventRecordID": _txt(s.get("EventRecordID")),
              "processID": _txt(ex.get("ProcessID")), "threadID": _txt(ex.get("ThreadID")),
              "channel": _txt(s.get("Channel")), "computer": _txt(s.get("Computer"))}
    data, unnamed = {}, []
    if isinstance(ed, dict):
        for k, v in ed.items():
            if k.startswith("#"):
                continue
            if k == "Data":                                  # <Data> without Name → joined into eventdata.data
                vals = v.get("#text", v) if isinstance(v, dict) else v
                unnamed += [str(x) for x in (vals if isinstance(vals, list) else [vals]) if x not in (None, "")]
                continue
            data[k] = _txt(v)
    if unnamed:
        data["data"] = ", ".join(unnamed)
    return win_event(system, data)


def records(path):
    from evtx import PyEvtxParser
    for r in PyEvtxParser(str(path)).records_json():
        try:
            yield json.loads(r["data"])
        except (json.JSONDecodeError, KeyError):
            continue


def scan(rel):
    p = download(rel)
    hist, samples = collections.Counter(), {}
    for rec in records(p):
        w = to_wazuh(rec)["win"]
        key = (w["system"]["providerName"].replace("Microsoft-Windows-", ""), w["system"]["eventID"])
        hist[key] += 1
        samples.setdefault(key, w["eventdata"])
    print(f"{rel}: {sum(hist.values())} 이벤트")
    for (prov, eid), n in hist.most_common(12):
        d = samples[(prov, eid)]
        brief = {k: v[:70] for k, v in list(d.items())[:0]}
        show = {k: d[k][:80] for k in ("image", "commandLine", "targetObject", "sourceImage", "targetImage", "pipeName", "imagePath", "serviceName", "targetUserName") if k in d}
        print(f"  {prov:22} id={eid:<5} x{n:<5} {json.dumps(show, ensure_ascii=False)[:230]}")


def build():
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for old in list(TESTS.glob("*/tp_pub_*.jsonl")) + list(TESTS.glob("_known_miss/*/pub_*.jsonl")):
        old.unlink()
    counts = collections.Counter()
    for m in man["entries"]:
        p = download(m["evtx"])
        want = set(m.get("event_ids", []))
        needle = m.get("contains", "").lower()          # 정규화된 값(역슬래시 한 번)에서 찾는 문자열
        out = []
        for rec in records(p):
            w = to_wazuh(rec)
            if want and w["win"]["system"]["eventID"] not in want:
                continue
            if needle:
                from sigma_eval import normalize
                n = normalize(w)
                if not n or needle not in "\n".join(str(v) for v in n[0].values()).lower():
                    continue
            out.append(w)
            if len(out) >= m.get("max", 20):
                break
        if not out:
            print("비어 있음:", m["rule"], m["evtx"]); continue
        counts[m["rule"]] += 1
        known = m.get("known_miss", False)              # 알려진 놓침: 시험 목록(tp)에 넣지 않고 _known_miss/ 에 따로 둔다 (실패가 CI 를 깨지 않게)
        d = (TESTS / "_known_miss" / m["rule"]) if known else (TESTS / m["rule"])
        d.mkdir(parents=True, exist_ok=True)
        name = f"pub_{counts[m['rule']]:02d}.jsonl" if known else f"{m.get('kind', 'tp')}_pub_{counts[m['rule']]:02d}.jsonl"
        (d / name).write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in out) + "\n", encoding="utf-8", newline="\n")
        print(f"{m['rule']:46} <- {m['evtx'].split('/')[-1][:50]:50} {len(out)}건" + ("  [알려진 놓침]" if known else ""))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) >= 3 and sys.argv[1] == "scan":
        scan(sys.argv[2])
    elif len(sys.argv) >= 2 and sys.argv[1] == "build":
        build()
    else:
        print(__doc__)
