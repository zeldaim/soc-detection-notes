# ATT&CK 탐지 룰 — Sigma 원본 · Wazuh 변환 · 테스트

Windows(Sysmon + Security/System 로그) 대상 탐지 룰 18개. **Sigma 가 원본**이고, Wazuh 4.9 룰은 그걸 옮긴 것이다.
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
├── make_synthetic.py         합성 이벤트 생성 (Wazuh 에이전트 형식, 역슬래시 두 번)
├── extract_real.py           archives.json → tests/<룰>/tp_real_NN.jsonl
└── REAL_LOG_RUNBOOK.md       랩에서 실로그 만드는 절차 + 실환경 Wazuh 확인
```

## 검증 단계 — 어디까지 확인됐나

| 단계 | 무엇을 보장하나 | 상태 |
|---|---|---|
| 1. `sigma check` | 문법 · ATT&CK 태그 유효 | ✅ 오류 0, 이슈 0 |
| 2. 합성 tp/tn | 룰 논리가 의도대로 쓰였다 (필터 포함) | ✅ 56개 파일 통과 — [TEST_RESULTS.md](TEST_RESULTS.md) |
| 3. Sigma ↔ Wazuh 대조 | XML 로 옮기며 생긴 실수가 없다 | ✅ 불일치 0 |
| 4. 랩 실로그 tp | 실제 공격 도구가 만든 로그를 잡는다 | ⏳ 0/18 — [REAL_LOG_RUNBOOK.md](../tools/REAL_LOG_RUNBOOK.md) |
| 5. 실환경 Wazuh 발동 | 에이전트 → 매니저 → alerts.json 까지 | ⏳ 0/18 |
| 6. 정상 기준선 오탐 | 평소 로그에서 얼마나 울리나 | ⏳ 미측정 — [TUNING_LOG.md](TUNING_LOG.md) |

2·3 은 **내가 쓴 이벤트로 내가 쓴 룰을 시험한 것**이다. 탐지가 된다고 말할 수 있는 건 4·5 를 통과한 룰뿐이다.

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
- **경로 구분자는 `\\+`.** 에이전트가 eventdata 의 역슬래시를 두 번 써서 보낸다 (T1547 기록 05편). 한 번이든 두 번이든 맞게.
- **`wazuh-logtest` 를 믿지 않는다.** logtest 는 windows_eventchannel 디코더를 타지 않아 Windows 룰은 판정이 안 나온다.
  그래서 3단계는 로컬 대조, 5단계는 실제 에이전트로 한다.
- **알려진 위험:** 기본 Sysmon 룰(92xxx)도 같은 부모의 자식이다. 기본 룰이 먼저 걸리면 이 룰이 평가되지 않을 수 있다 — 5단계에서 확인할 항목.

## 알려진 사각지대 (테스트로 남김)

- 브루트포스: **IP 분산**(IP 12개가 1번씩)은 못 잡는다 — `T1110.001_windows_bruteforce/tn_syn_03`. 계정 기준 상관 룰이 따로 필요.
- 명령줄 기반 룰(T1059.001, T1490, T1685 …)은 난독화(`^` 삽입, 환경 변수 치환)에 약하다. 실로그 단계에서 우회 케이스를 tn 이 아니라 **tp 로** 추가해 실패를 기록할 것.
