#!/usr/bin/env python3
"""corpus_fn 이 찾은 '룰이 안 울린 공격 로그'의 이벤트를 룰 조건과 나란히 보여 준다 (왜 놓쳤는지 확인용)."""
import json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_public_evtx import CACHE, download, records, to_wazuh   # noqa: E402
from sigma_eval import RULES_DIR, load_rules, normalize             # noqa: E402
sys.stdout.reconfigure(encoding="utf-8")

rules = {r.stem: r for r in load_rules(RULES_DIR)}
tree = json.loads((CACHE / "tree.json").read_text(encoding="utf-8"))["tree"]
path = lambda name: next(t["path"] for t in tree if t["path"].endswith(name))

CASES = [
    ("T1053.005_schtasks_suspicious_create", "PanacheSysmon_vs_AtomicRedTeam01.evtx", lambda e: e["EventID"] == "1" and re.search(r"schtasks.*/create", e.get("CommandLine", ""), re.I), ("Image", "CommandLine", "ParentImage")),
    ("T1053.005_schtasks_suspicious_create", "panache_sysmon_vs_EDRTestingScript.evtx", lambda e: e["EventID"] == "1" and re.search(r"schtasks.*/create", e.get("CommandLine", ""), re.I), ("Image", "CommandLine", "ParentImage")),
    ("T1547.001_run_key_persistence", "lm_remote_registry_sysmon_1_13_3.evtx", lambda e: e["EventID"] == "13" and re.search(r"\\CurrentVersion\\Run\\", e.get("TargetObject", ""), re.I), ("Image", "TargetObject", "Details")),
    ("T1547.001_run_key_persistence", "wmi_remote_registry_sysmon.evtx", lambda e: e["EventID"] == "13" and re.search(r"\\CurrentVersion\\Run\\", e.get("TargetObject", ""), re.I), ("Image", "TargetObject", "Details")),
    ("T1547.001_run_key_persistence", "evasion_persis_hidden_run_keyvalue_sysmon_13.evtx", lambda e: e["EventID"] == "13" and re.search(r"\\CurrentVersion\\Run", e.get("TargetObject", ""), re.I), ("Image", "TargetObject", "Details")),
    ("T1003.001_lsass_memory_access", "CA_sysmon_hashdump_cmd_meterpreter.evtx", lambda e: e["EventID"] == "10" and re.search(r"lsass\.exe$", e.get("TargetImage", ""), re.I), ("SourceImage", "GrantedAccess", "CallTrace")),
    ("T1003.001_lsass_memory_access", "sysmon_privesc_from_admin_to_system_handle_inheritance.evtx", lambda e: e["EventID"] == "10" and re.search(r"lsass\.exe$", e.get("TargetImage", ""), re.I), ("SourceImage", "GrantedAccess", "CallTrace")),
]
for rule, name, pick, fields in CASES:
    r = rules[rule]
    print(f"\n=== {rule} <- {name}")
    shown = 0
    for rec in records(download(path(name))):
        n = normalize(to_wazuh(rec))
        if not n or not pick(n[0]):
            continue
        ev = n[0]
        print("  이벤트:", {f: (ev.get(f, "")[:95]) for f in fields}, "| 룰 판정:", r.match(ev))
        shown += 1
        if shown >= 3:
            break
    sel = {k: v for k, v in r.detection.items() if k != "condition"}
    print("  룰 조건:", r.detection.get("condition"), "|", json.dumps({k: v for k, v in sel.items()}, ensure_ascii=False)[:330])
