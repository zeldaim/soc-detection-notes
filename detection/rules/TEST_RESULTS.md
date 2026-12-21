# 테스트 결과

`python detection/tools/run_tests.py` 가 쓴 파일 — 손으로 고치지 않는다.

- 룰 19개 · 테스트 파일 98개 (실제 랩 로그 tp 0개 · 타인의 공개 실로그 tp 25개, 나머지는 합성)
- 실패 0건
- **합성 이벤트로 통과한 것은 '룰 논리가 의도대로 쓰였다'는 뜻이지 '실제 공격을 잡는다'는 뜻이 아니다.** 실제 재현 로그(tp_real)가 있는 룰만 탐지가 확인된 것으로 본다.

| ATT&CK | 룰 | 레벨 | 탐지(tp) | 오탐 없음(tn) |
|---|---|---|---|---|
| T1003.001 | LSASS Dump via comsvcs.dll MiniDump | critical | 2/2 (공개 실로그 1/1) | 1/1 |
| T1003.001 | Suspicious LSASS Process Access | high | 5/5 (공개 실로그 3/3) | 2/2 |
| T1021.002, T1569.002 | PsExec Service Named Pipe | medium | 3/3 (공개 실로그 1/1) | 1/1 |
| T1036.003 | Renamed Windows System Binary | high | 5/5 (공개 실로그 2/2) | 4/4 |
| T1053.005 | Scheduled Task Created with Suspicious Action | medium | 7/7 (공개 실로그 4/4) | 2/2 |
| T1059.001 | PowerShell Encoded Command Execution | high | 6/6 (공개 실로그 1/1) | 4/4 |
| T1087.002, T1018 | Domain Admin and Domain Controller Discovery | medium | 2/2 | 1/1 |
| T1098 | Member Added to Local Administrators | high | 2/2 (공개 실로그 1/1) | 1/1 |
| T1105 | Certutil Used to Download a File | high | 2/2 (공개 실로그 1/1) | 1/1 |
| T1110.001 | Windows Brute Force from One Source | high | 1/1 | 3/3 |
| T1136.001 | Local User Account Created | medium | 2/2 (공개 실로그 1/1) | 1/1 |
| T1218.005 | Mshta Executing Remote or Inline Script | high | 4/4 (공개 실로그 2/2) | 1/1 |
| T1490 | Shadow Copy or Backup Catalog Deletion | critical | 3/3 (공개 실로그 1/1) | 1/1 |
| T1543.003 | Service Installed with Suspicious ImagePath | high | 4/4 (공개 실로그 2/2) | 1/1 |
| T1547.001 | Run Key Persistence to User-Writable Path | medium | 8/8 (공개 실로그 5/5) | 2/2 |
| T1548.002 | UAC Bypass via ms-settings Handler (fodhelper) | high | 1/1 | 1/1 |
| T1558.003 | Kerberoasting — RC4 Service Ticket Request | high | 1/1 | 2/2 |
| T1685.005 | Windows Event Log Cleared with wevtutil | high | 2/2 | 1/1 |
| T1685 | Defender Disabled or Excluded via PowerShell | high | 5/5 | 3/3 |

## 실패

- 없음

## 룰 간 중복 탐지 (다른 룰의 공격 이벤트에도 걸림 — 실패 아님, 경보 묶기 대상)

- T1053.005_schtasks_suspicious_create ← T1218.005_mshta_remote_script/tp_pub_02.jsonl
