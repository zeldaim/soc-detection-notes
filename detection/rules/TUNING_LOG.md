# 오탐 튜닝 기록

두 종류를 구분해서 적는다.
- **설계 단계 필터** — 데이터를 보기 전에, 공개 자료와 흔한 관리 도구를 근거로 넣은 것. 근거가 약하다.
- **측정 후 튜닝** — 랩의 정상 로그(기준선)에 돌려 실제로 울린 것을 보고 바꾼 것. 숫자가 있어야 한다.

## 기준선 측정 절차

1. 공격 없이 평소처럼 Windows VM 을 24시간 사용 (브라우저, 업데이트, Office, 개발 도구).
2. `docker exec single-node-wazuh.manager-1 cat /var/ossec/logs/archives/archives.json > baseline.json`
3. `python detection/tools/sigma_eval.py scan baseline.json`
4. 울린 룰마다 아래 표에 한 줄: 무엇이 울렸나 → 정상인가 → 무엇을 바꿨나 → 다시 돌린 결과.
5. 바꾼 뒤에는 그 정상 이벤트를 `extract_real.py --kind tn` 으로 테스트에 넣어 **다시 울리지 않음을 고정**한다.

## 측정 후 튜닝

| 날짜 | 룰 | 기준선 이벤트 수 | 발동 | 원인 | 조치 | 재측정 |
|---|---|---|---|---|---|---|
| — | — | — | — | 아직 측정 전 | — | — |

## 공개 실로그로 찾은 놓침 (2026-12-21)

**출처:** [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) — 타인이 실제 공격 도구로 남긴 Windows 로그 278개 파일 · 37,364 이벤트. 내 랩의 로그가 아니다.
**방법:** `tools/corpus_scan.py` 로 룰 18개 전부를 코퍼스에 돌리고, `tools/corpus_fn.py` 로 룰과 무관한 단순 정규식이 뽑은 정답 후보와 비교(파일 단위). 판정은 Sigma 판정기이며 Wazuh 에이전트 → 매니저 경로는 거치지 않았다.
**한계:** 코퍼스는 **공격 로그뿐**이라 오탐은 못 잰다(검증 6단계는 여전히 미측정). 아래 보강은 같은 코퍼스의 놓친 로그를 보고 했으므로 보강 후 수치는 낙관적이다.

놓친 실제 공격 (보강 전, 모두 `tests/<룰>/tp_pub_*.jsonl` 로 고정 — 이 파일은 레포에 안 올리고 `public_evtx_manifest.json` 으로 다시 만든다):

| 룰 | 놓친 로그 | 원인 | 조치 |
|---|---|---|---|
| T1053.005 | `schtasks /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe` | 동작 목록에 `cmd.exe /c` 는 있지만 `/TR` 의 단독 cmd.exe 는 없음 | `/TR` 대상이 cmd · wscript · cscript · regsvr32 이면 추가 |
| T1053.005 | `schtasks /create /tn "mysc" /tr ...\calc.exe /sc ONLOGON /ru "System"` | 로그온 · 부팅 시 SYSTEM 권한으로 도는 작업을 안 봄 | `/sc onlogon\|onstart` + `/ru system` 조합 추가 |
| T1547.001 | 값 `rundll32.exe a.dll, DllMain` (wmiprvse 가 HKLM Run 에 씀), `Rundll32.exe smssvc.dll,Start` (svchost 가 원격 레지스트리로 씀) | 값 경로 목록에 rundll32 가 없음 | 경로 없는 DLL 이름을 받는 rundll32 추가 (정상 사용은 대개 전체 경로) |
| T1547.001 | 값 `"c:\windows\tasks\taskhost.exe"` | `\Windows\Tasks\` (사용자 쓰기 가능, 숨김 장소)가 목록에 없음 | 목록에 추가 |
| T1003.001 (lsass 접근) | meterpreter hashdump, GrantedAccess `0x1f1fff` | 허용 값이 정확히 5개 | 흔한 도구 값 `0x1f0fff` `0x1f1fff` `0x1f3fff` 추가 |

**보강하지 않은 것 (남은 놓침)**
- T1547.001: 값이 아니라 **쓴 프로세스(Image)** 가 `C:\Users\Public\tools\evasion\a.exe` 처럼 쓰기 가능한 경로인 경우. 이번 로그(`taskhost.exe` 값)는 `\Windows\Tasks\` 추가로 잡혔지만 그건 값 쪽 우연이고, Image 경로 조건 자체는 아직 없다. 다른 필드끼리의 OR 이라 Wazuh 에서는 룰이 두 개가 돼서 Sigma 와 일대일 대조(`wazuh_parity.py`)가 깨진다. 대조 방식을 바꾸고 나서 추가할 것.
- T1003.001 (lsass 접근): `python.exe` 가 `0x101ffb` 로 연 경우(핸들 상속 권한 상승 시험). 특이한 값이라 그대로 두었다. 일반 해법은 `PROCESS_VM_READ(0x10)` 비트 검사지만 정상 접근(작업 관리자 · 보안 도구)이 늘 가능성이 커서 기준선 없이는 넣지 않는다.
- 이 코퍼스에 해당 공격이 **없어서 평가하지 못한** 룰: T1087.002 · T1110.001(분산 아닌 대량 실패) · T1548.002(fodhelper, 코퍼스에는 sdclt · eventvwr 만) · T1558.003 · T1685 · T1685.005(코퍼스에는 명령이 아니라 로그 삭제 **이벤트** 104 · 1102 만 있다 — 이 룰은 그 이벤트를 안 본다).

## Wazuh 가 실제로 보는 값으로 다시 시험해서 찾은 것 (2026-12-21)

**계기:** 테스트 이벤트가 매니저가 만드는 모양과 달랐다. 매니저 디코더(`winevtchannel.c`, v4.9.0)를 읽어 보니
① 이벤트 XML 을 한 번 더 JSON 이스케이프한다(134행) → 값의 `\` 는 `\\`, **`"` 는 `\"`** ② `severityValue` 를 붙인다 ③ `-` 값을 버린다.
①의 큰따옴표는 이 랩의 실제 알림(T1547 1편 1906행 `powershell \\\"$null …`)에서도 확인했다. `tools/wazuh_format.py` 로 재현하고
`tools/test_wazuh_format.py` 로 실제 알림 값에 고정했다.

| 룰 | 증상 (Wazuh XML 에서만) | 원인 | 조치 | 확인 |
|---|---|---|---|---|
| 100303 T1547.001 | OneDrive 정상 값에 **오탐** | 필터 `OneDrive\.exe" /background$` 가 `\"` 를 못 맞춤 | `OneDrive\.exe\\?" /background$` | tn_syn_01 |
| 100303 T1547.001 | 따옴표 친 `"…\rundll32.exe" x.dll` **놓침** | `rundll32(\.exe)?"?\s+` 다음이 `\` | `(\\?")?` | 새 tp_syn_03 |
| 100304 T1053.005 | 공개 실제 공격 `schtasks … /ru "System"` **놓침** | `/ru\s+"?system` 다음이 `\"` | `/ru\s+(\\?")?system`, `/tr` 도 같게 | tp_pub_04, 새 tp_syn_03 |

**수정 전 패턴으로 되돌려 보면** `wazuh_parity.py` 가 4건 불일치로 실패하고, 수정 후 0건이다 (테스트가 버그를 실제로 잡는지 확인).

**룰 트리 시뮬레이션** (`tools/wazuh_tree_sim.py`, 기본 룰 4,481개 + 우리 룰, Wazuh 소스의 형제 순서 규칙대로):
- 100301 T1003.001 (L12) 은 같은 레벨의 기본 룰 **92900** (`0945-sysmon_id_10.xml`, `GrantedAccess 0x1010|0x40`) 보다 뒤에 있다 →
  mimikatz `sekurlsa`(0x1010) 는 92900 으로 알림이 나고 100301 은 안 나온다. 탐지는 되므로 그대로 두고 `tools/known_overlaps.json` 에 기록.
- 100303 · 100317 은 기본 형제 룰보다 레벨이 높아 **먼저** 검사된다. 처음 EXPERIMENTS 에 적은 "기본 룰에 진다"는 가설은 소스를 읽기 전에 쓴 **틀린 내용**이었다.

## 변형 시험(EXP-05)으로 찾은 빈틈 4개 보강 (2026-12-21)

**계기:** `detection/embeddings/embed_lab.py` 의 변형 시험. 모든 변형은 Windows 11 에서 무해한 명령(`Write-Output ok`)으로
**실제로 실행되는지 먼저 확인**했다 (PowerShell 5.1 · 7). 실행 안 되는 변형(cmdlet 파라미터 앞 `/`)은 시험에서 뺐다.

| 룰 | 빈틈 (수정 전 탐지율) | 원인 | 조치 | 회귀 시험 |
|---|---|---|---|---|
| 100300 T1059.001 | `-EncodedCommand` 축약 15개 중 11개 놓침 (21%) | 정규식이 `-e/-ec/-enc/-encodedcommand` 만 앎. `-en`, `-enco` … 도 실행됨(15개 전부 확인) | `e(c\|n(c(o(d(…)?)?)?)?)?` 모든 축약 | tp_syn_04 (`-en`), tp_syn_05 |
| 100300 · 100314 | en-dash `–enc`, `–ExclusionPath` (0%) | ASCII `-` 만 봄 | `(?:-\|/\|–\|—\|―)` (Sigma windash 와 같은 5개). cmdlet 파라미터는 `/` 제외 | tp_syn_05, T1685 tp_syn_04 |
| 100314 T1685 | `Add-MpPreference  -ExclusionPath` 공백 두 칸 (96%) | `contains` 가 공백 한 칸 고정 | `\s` + `.*` 정규식, `Set-MpPreference -Exclusion…` 도 포함, 파라미터 축약(`-ExclusionPa`) 허용 | T1685 tp_syn_03, tp_syn_05 |
| (새 룰) 100319 T1036.003 | 이름 바꾼 실행 파일 (7%) — 19개 룰 모두 `OriginalFileName` 을 안 봄 | Wazuh 는 한 룰에서 두 필드를 OR 로 못 묶음 | 감시 도구 14개의 `OriginalFileName` 인데 `Image` 이름이 다르면 경보. 값은 이 PC 의 실제 파일에서 읽음 (**nltest → `nltestrk.exe`**) | tp_syn_01~03, tn 4개 |

**확인한 것**
- 수정 전 룰로 되돌리면 새 tp 5개가 `안 걸림` 으로 실패, 수정 후 0건 — 시험이 빈틈을 실제로 잡는다.
- 공개 코퍼스 전체(278개 파일 · 37,364 이벤트)에서 수정 전후 룰을 이벤트 단위로 비교: T1059·T1685 변경으로 **달라진 이벤트 0건**(회귀·새 오탐 없음).
  새 룰 100319 는 **2건 추가로 울림 — 둘 다 실제 공격**: `cmd.exe` 를 `i.exe` 로 바꿔 zip 안에서 실행(sysmon_zipexec), `cmd.exe` 사본을
  `C:\program.exe` 로 둔 따옴표 없는 서비스 경로 권한 상승. 둘 다 공개 실로그 tp 로 등록 → 공개 실로그 시험 25/26, 룰 13/19.
- `sigma_eval.py` 에 `windash` 수식어 추가(pySigma 와 같은 의미: 단어 앞 `-`/`/` 만 5가지로 확장). `hunt.py` 로 SigmaHQ 룰을 돌릴 때도 쓰인다.

**룰 트리 시뮬레이션이 새로 보여 준 것** (`known_overlaps.json` 에 기록, 탐지는 유지)
- 합성 이벤트에 실제 Sysmon 처럼 `OriginalFileName` 을 넣자 **100312(certutil)가 기본 92075 에 진다**는 것이 드러났다
  (`-urlcache … .exe` 부분만, 같은 L12 라 기본 룰 먼저). 실환경에서는 처음부터 그랬을 것이다 — 시험 데이터가 현실과 달라 안 보였던 것.
- 100319 는 이름을 `dllhost.exe` 로 바꾼 경우만 기본 61638 에 진다.

**아직 안 본 것:** cmdlet 파라미터 별칭(`-drtm`), 환경 변수 경로, `^` 이스케이프(해당 tp 없음), 다른 감시 도구의 이름 바꾸기 조합(powershell → certutil.exe 같은 '다른 감시 이름'으로 바꾸기는 못 잡음 — 룰 falsepositives 에 적음).

## 설계 단계 필터 (검증 전)

| 룰 | 필터 | 근거 | 위험 |
|---|---|---|---|
| T1059.001 | 부모가 `CcmExec.exe` | SCCM 이 인코딩된 스크립트를 실행 | 공격자가 SCCM 을 장악하면 사각지대 |
| T1003.001 (lsass access) | MsMpEng · wininit · csrss · svchost · wmiprvse · MRT | 정상적으로 lsass 핸들을 여는 시스템 프로세스 | 이미지 경로가 아니라 **이름 끝만** 봄 → `C:\Temp\svchost.exe` 로 우회 가능. 실로그 후 전체 경로로 좁힐 것 |
| T1547.001 | OneDrive `/background`, Teams Update.exe | AppData 에 등록하는 대표적 정상 앱 | 개인 PC 마다 다름 → 기준선 필요 |
| T1136.001 | 생성자 `svc_provision` | 랩의 가상 프로비저닝 계정 (실존 X) | 조직마다 바꿔야 하는 자리 표시 |
| T1558.003 | 서비스 이름 `$` 끝 · `krbtgt` | 컴퓨터 계정·TGT 는 Kerberoasting 대상 아님 | RC4 를 쓰는 레거시 앱이 있으면 오탐 다수 |

## 다음에 볼 것

- lsass 필터를 이름 끝(`endswith`)에서 전체 경로(`C:\Windows\System32\...`)로 좁히면 우회는 줄지만 Defender 플랫폼 경로(버전 폴더)가 바뀔 때마다 오탐 → 어느 쪽 비용이 큰지 기준선으로 판단.
