#!/usr/bin/env python3
"""corpus_scan 의 보조 검증: (1) Channel 이 빈 이벤트의 정체, (2) 룰과 무관한 단순 정규식으로 뽑은 '정답 후보'를 룰이 놓쳤는가."""
import collections, json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_public_evtx import CACHE, download, records, to_wazuh   # noqa: E402
from sigma_eval import RULES_DIR, load_rules, normalize             # noqa: E402
sys.stdout.reconfigure(encoding="utf-8")

files = sorted(t["path"] for t in json.loads((CACHE / "tree.json").read_text(encoding="utf-8"))["tree"] if t["path"].lower().endswith(".evtx"))
rules = {r.stem: r for r in load_rules(RULES_DIR)}
# 정답 후보: (룰, 이벤트 조건 함수, 설명)
S = lambda e: e.get("Channel") == "Microsoft-Windows-Sysmon/Operational"
cand = {
 "T1059.001_powershell_encoded_command": (lambda e: S(e) and e["EventID"] == "1" and re.search(r"powershell.*\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", e.get("CommandLine", ""), re.I), "powershell -enc <base64>"),
 "T1053.005_schtasks_suspicious_create": (lambda e: S(e) and e["EventID"] == "1" and re.search(r"schtasks(\.exe)?\"?\s+.*/create", e.get("CommandLine", ""), re.I), "schtasks /create (모두)"),
 "T1547.001_run_key_persistence": (lambda e: S(e) and e["EventID"] == "13" and re.search(r"\\CurrentVersion\\Run\\", e.get("TargetObject", ""), re.I), "Sysmon13 ...\\Run\\ 값 쓰기 (모두)"),
 "T1105_certutil_download": (lambda e: S(e) and e["EventID"] == "1" and re.search(r"certutil.*(-urlcache|-split|-f\b).*https?://", e.get("CommandLine", ""), re.I), "certutil + URL"),
 "T1218.005_mshta_remote_script": (lambda e: S(e) and e["EventID"] == "1" and re.search(r"mshta(\.exe)?\"?\s+(https?:|javascript:|vbscript:)", e.get("CommandLine", ""), re.I), "mshta http/javascript/vbscript"),
 "T1490_shadow_copy_deletion": (lambda e: S(e) and e["EventID"] == "1" and re.search(r"(vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete|wbadmin.*delete\s+(catalog|backup)|bcdedit.*recoveryenabled)", e.get("CommandLine", ""), re.I), "섀도 복사본/백업 삭제"),
 "T1543.003_suspicious_service_install": (lambda e: e.get("EventID") == "7045" and e.get("Channel") == "System", "System 7045 (모두)"),
 "T1003.001_lsass_memory_access": (lambda e: S(e) and e["EventID"] == "10" and re.search(r"\\lsass\.exe$", e.get("TargetImage", ""), re.I), "Sysmon10 대상 lsass (모두)"),
 "T1685.005_event_log_cleared": (lambda e: re.search(r"wevtutil(\.exe)?\"?\s+(cl|clear-log)\b", e.get("CommandLine", ""), re.I), "wevtutil cl"),
 "T1136.001_local_account_created": (lambda e: e.get("EventID") == "4720", "Security 4720 (모두)"),
 "T1098_added_to_local_admins": (lambda e: e.get("EventID") == "4732", "Security 4732 (모두)"),
}
chan_empty = collections.Counter()
res = {k: {"cand": [], "missed": []} for k in cand}
for rel in files:
    for rec in records(download(rel)):
        w = to_wazuh(rec); n = normalize(w)
        if not n:
            continue
        ev = n[0]
        if not ev["Channel"]:
            chan_empty[w["win"]["system"]["providerName"] or "(provider 없음)"] += 1
        for k, (fn, _) in cand.items():
            if fn(ev):
                res[k]["cand"].append((rel, ev))
                if not rules[k].match(ev):
                    res[k]["missed"].append((rel, ev))
hits = json.loads((CACHE / "corpus_hits.json").read_text(encoding="utf-8"))
print("파일 단위: 정답 후보가 있는 파일 중 룰이 한 번도 안 울린 파일 (cmd /c 래퍼 이벤트는 자식 프로세스 이벤트로 잡히므로 이벤트 단위 놓침보다 정확하다)")
for k in cand:
    cf = sorted({rel for rel, _ in res[k]["cand"]})
    miss = [f for f in cf if f not in hits.get(k, {})]
    print(f"  {k[:40]:40} 후보 파일 {len(cf):2} · 룰이 울린 파일 {len(cf) - len(miss):2} · 안 울린 파일 {len(miss)}")
    for f in miss[:4]:
        print("        안 울림:", f.split("/")[-1][:70])
print()
print("Channel 이 빈 이벤트의 provider 상위:", dict(chan_empty.most_common(6)))
print(f"\n{'룰':40} {'정답후보':>6} {'놓침':>5}  (후보 조건)")
for k, (_, desc) in cand.items():
    c, m = res[k]["cand"], res[k]["missed"]
    print(f"{k[:40]:40} {len(c):6} {len(m):5}  {desc}")
    for rel, ev in m[:3]:
        print(f"      놓침: {rel.split('/')[-1][:44]:44} {(ev.get('CommandLine') or ev.get('TargetObject') or ev.get('TargetImage') or ev.get('ServiceName') or ev.get('TargetUserName') or '')[:80]}")
