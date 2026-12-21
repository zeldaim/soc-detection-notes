# ATT&CK 탐지 룰 — Sigma 원본 · Wazuh 변환 · 테스트

Windows(Sysmon + Security/System 로그) 대상 탐지 룰 19개. **Sigma 가 원본**이고, Wazuh 4.9 룰은 그걸 옮긴 것이다.
ATT&CK 은 **v20.1** 기준이다. v20 에서 Defense Evasion 이 Stealth(TA0005)와 Defense Impairment(TA0112)로 나뉘었고,
T1070.001 은 T1685.005, T1562.001 은 T1685 로 바뀌었다. Wazuh `<mitre>` 는 Wazuh 의 ATT&CK DB 가 아직 옛 ID 라서 옛 ID 를 쓴다.

```
rules/
├── sigma/                    원본 19개 (탐지 18 + 브루트포스 상관용 기반 룰 1)
├── wazuh/0910-attack_detection_rules.xml   ID 100300–100318
├── tests/<룰>/               tp_* 걸려야 함 · tn_* 걸리면 안 됨 · _syn_ 합성 · _real_ 랩 실로그
├── TEST_RESULTS.md           run_tests.py 가 쓰는 결과표
└── TUNING_LOG.md             오탐 튜닝 기록
tools/
├── sigma_eval.py             작은 Sigma 판정기 + `scan` (정상 로그 기준선 오탐 측정)
├── run_tests.py              tp/tn 테스트 + 룰 간 중복 탐지 표시
├── wazuh_parity.py           같은 이벤트로 Sigma 와 Wazuh XML 의 답이 같은지 대조
├── make_synthetic.py         합성 이벤트 생성 (Wazuh 매니저가 디코딩한 형식 — wazuh_format.py)
├── wazuh_format.py           매니저 디코더(winevtchannel.c) 재현: \\ · \" 이스케이프, severityValue, '-' 제거
├── wazuh_tree_sim.py         기본 룰 4,481개 + 우리 룰로 Wazuh 룰 트리를 다시 만들어 '실제로 어느 룰이 알림을 내나' 확인
├── known_overlaps.json       기본 룰에 지는 것을 알고 둔 경우와 이유
├── extract_real.py           archives.json → tests/<룰>/tp_real_NN.jsonl
├── fetch_public_evtx.py      공개 evtx → tests/<룰>/tp_pub_NN.jsonl (manifest 대로, `scan` 으로 내용 확인)
├── public_evtx_manifest.json 어떤 공개 로그를 어떤 룰의 시험으로 쓰는지 (이벤트 원문은 레포에 없음)
├── corpus_scan.py            공개 코퍼스 전체에 룰 19개를 돌려 걸린 파일을 본다
├── corpus_fn.py · corpus_diag.py   룰이 놓친 공격 로그 찾기 · 놓친 이유를 룰 조건과 나란히 보기
└── REAL_LOG_RUNBOOK.md       랩에서 실로그 만드는 절차 + 실환경 Wazuh 확인
```

## 검증 단계 — 어디까지 확인됐나

| 단계 | 무엇을 보장하나 | 상태 |
|---|---|---|
| 1. `sigma check` | 문법 · ATT&CK 태그 유효 | ✅ 오류 0, 이슈 0 |
| 2. 합성 tp/tn | 룰 논리가 의도대로 쓰였다 (필터 포함) | ✅ 56개 파일 통과 — [TEST_RESULTS.md](TEST_RESULTS.md) |
| 3. Sigma ↔ Wazuh 대조 | XML 로 옮기며 생긴 실수가 없다 | ✅ 불일치 0 |
| 4a. **타인의 공개 실로그** tp | 실제 공격 도구가 남긴 로그를 잡는다 (내 랩이 아님) | 🟡 룰 13/19 가 공개 실제 공격 로그에서 울림 · 6/19 는 코퍼스에 해당 공격이 없어 평가 못 함 — [아래](#공개-실로그-검증-2026-12-21) |
| 4b. 내 랩 실로그 tp | 내 환경(Sysmon + 에이전트)에서 재현한 로그를 잡는다 | ⏳ 0/19 — [REAL_LOG_RUNBOOK.md](../tools/REAL_LOG_RUNBOOK.md) (관리자 권한 · Sysmon · 에이전트 필요) |
| 5. 실환경 Wazuh 발동 | 에이전트 → 매니저 → alerts.json 까지 | ⏳ 0/19 |
| 6. 정상 기준선 오탐 | 평소 로그에서 얼마나 울리나 | ⏳ 미측정 — 공개 코퍼스는 공격 로그뿐이라 오탐을 못 잰다. [TUNING_LOG.md](TUNING_LOG.md) |

2·3 은 **내가 쓴 이벤트로 내가 쓴 룰을 시험한 것**이다. 4a 는 처음으로 **남이 만든 실제 공격 로그**에 돌린 것이지만, Sigma 판정기 기준이고 Wazuh 에이전트 → 매니저 경로는 거치지 않았다(5단계). 룰이 실환경에서 발동한다고 말할 수 있는 건 5 를 통과한 룰뿐이다.

## 공개 실로그 검증 (2026-12-21)

[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (278개 파일 · 37,364 이벤트, 모두 타인이 실제 공격 도구로 남긴 로그)에 룰 18개를 전부 돌렸다. 이 레포에는 이 로그를 두 용도로 썼다: 룰이 울리는지, 그리고 **룰과 무관한 단순 정규식이 뽑은 정답 후보를 룰이 놓치는지**.

| 결과 | 룰 |
|---|---|
| 실제 공격 로그에서 울림 (12) | T1003.001 comsvcs · T1003.001 lsass 접근 (13개 파일) · T1021.002 · T1053.005 · T1059.001 · T1098 · T1105 · T1136.001 · T1218.005 · T1490 · T1543.003 · T1547.001 |
| 코퍼스에 해당 공격이 없어 평가 못 함 (6) | T1087.002 · T1110.001 · T1548.002(코퍼스에는 sdclt · eventvwr 만) · T1558.003 · T1685 · T1685.005(코퍼스에는 명령이 아니라 로그 삭제 **이벤트** 104 · 1102 만) |

**놓친 실제 공격 7건을 찾았고 그중 6건을 보강했다** (T1053.005 2건 · T1547.001 3건 · T1003.001 1건 — 자세한 원인은 [TUNING_LOG.md](TUNING_LOG.md)). 보강 후 공개 실로그 시험 23/24 통과, Sigma ↔ Wazuh 대조 980건 불일치 0.
**남은 놓침:** `0x101ffb` 로 lsass 를 연 사례 1건(특이한 값이라 그대로 둠). 그리고 개념상 공백 하나: Run 키 값이 아니라 **쓴 프로세스(Image)가 쓰기 가능한 경로**인 경우는 여전히 못 본다(이번 사례는 값 쪽 보강으로 우연히 잡혔다). 대조 방식이 룰을 일대일로만 비교해서 룰을 못 늘렸다.

**이 수치를 읽는 법**
- 보강은 같은 로그의 놓친 사례를 보고 했으므로 **보강 후 수치는 낙관적**이다. 보강 전은 공개 실로그 24건 중 17건 탐지.
- 코퍼스가 공격뿐이라 **오탐은 하나도 못 쟀다.** 보강(`/ru system`, 경로 없는 rundll32 등)은 오탐을 늘릴 수 있다.
- 이벤트 원문은 라이선스가 불분명해 레포에 없다. `tools/public_evtx_manifest.json`(목록) + `python tools/fetch_public_evtx.py build` 로 다시 만든다 (`pip install evtx`).

테스트 자체를 시험했다: 판정을 항상 `False` 로 바꾸면 tp 30건이 실패하고, 필터(`not ...`)를 지우면 tn 5건이 실패한다.
Wazuh XML 에서 필터 하나를 지우거나 정규식에 오타를 넣으면 대조에서 불일치가 난다.

## 실행

```bash
pip install sigma-cli pyyaml
sigma check detection/rules/sigma
cd detection/tools
python run_tests.py          # TEST_RESULTS.md 갱신
python wazuh_parity.py
python sigma_eval.py scan archives.json   # 정상 로그에 룰별 발동 수
```

CI: `.github/workflows/detection-ci.yml` 이 위 과정을 push 마다 돌린다.

## Wazuh 로 옮길 때 내린 결정

- **`if_sid` 대신 `if_group`.** 4.9 에서 windows_eventchannel 이벤트에 `if_sid` 체인이 안 걸리는 걸 직접 겪고
  [wazuh/wazuh#36029](https://github.com/wazuh/wazuh/issues/36029) 로 보고했다. 그룹 이름은 v4.9.0 룰셋 원문에서 확인.
- **경로 구분자는 `\\+`, 큰따옴표는 `\\?"`.** 매니저가 이벤트 XML 을 한 번 더 JSON 이스케이프해서 값의 `\` 는 `\\`, `"` 는 `\"` 가 된다
  (`winevtchannel.c:134`, T1547 기록 05편에서 본 '역슬래시 두 번'의 실제 원인). 큰따옴표를 그대로 쓴 패턴 2개(100303 필터, 100304)가
  이것 때문에 실제로 틀려 있었다 — 2026-12-21 수정, [TUNING_LOG](TUNING_LOG.md).
- **`wazuh-logtest` 를 믿지 않는다.** logtest 는 windows_eventchannel 디코더를 타지 않아 Windows 룰은 판정이 안 나온다.
  그래서 3단계는 로컬 대조, 5단계는 실제 에이전트로 한다.
- **알려진 위험:** 기본 Sysmon 룰(92xxx)도 같은 부모의 자식이다. 기본 룰이 먼저 걸리면 이 룰이 평가되지 않을 수 있다 — 5단계에서 확인할 항목.

## 알려진 사각지대 (테스트로 남김)

- 브루트포스: **IP 분산**(IP 12개가 1번씩)은 못 잡는다 — `T1110.001_windows_bruteforce/tn_syn_03`. 계정 기준 상관 룰이 따로 필요.
- 명령줄 기반 룰(T1059.001, T1490, T1685 …)은 난독화(`^` 삽입, 환경 변수 치환)에 약하다. 실로그 단계에서 우회 케이스를 tn 이 아니라 **tp 로** 추가해 실패를 기록할 것.
