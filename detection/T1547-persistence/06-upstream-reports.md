# T1547 Persistence 탐지 — Wazuh 제보와 이후 확인된 것

> 1~5편 이후의 정리 (2026-12). 현재 상태: **FIM 경로 탐지 성공 · Sysmon EventID 13 경로는 열린 문제.**

## 현재 상태

| 경로 | 결과 | 근거 |
|---|---|---|
| Wazuh FIM 레지스트리 모니터링 (`...\CurrentVersion\Run`) | ✅ rule 752 `Registry Value Entry Added to the System` · 751 `Deleted` | [5편](05-detection-success.md) |
| Sysmon EventID 13 → 60000 → 60004 → 61600 → 92300 → 커스텀 룰 | ❌ `archives.json` 까지 도착, 알럿 0건 | [4편](04-implementation-status.md) · [5편](05-detection-success.md) |

FIM 은 주기 스캔이라 탐지가 `frequency` 만큼 늦고 "어떤 프로세스가 바꿨는지(`image`)" 를 모른다. Sysmon 경로가 살아나야 PowerShell 로 Run 키를 바꾼 경우(100220) 같은 탐지가 가능하다.

## Wazuh 에 올린 이슈

### [wazuh/wazuh#35707](https://github.com/wazuh/wazuh/issues/35707) — 2026-04-27
EventID 13 이 `archives.json` 에 도착하고 디코더도 `windows_eventchannel` 인데 알럿이 없다. 같은 랩에서 Security 채널(60106 로그온)은 정상이라 **Sysmon 채널 체인에만** 생기는 문제로 범위를 좁혔고, 시도한 것(60000 의 `<category>ossec</category>` 제거, 60004 · 61600 · 92300 레벨 덮어쓰기, `decoded_as windows_eventchannel` 독립 룰, `if_sid 60004` 독립 룰)을 모두 적었다.

### [wazuh/wazuh#36029](https://github.com/wazuh/wazuh/issues/36029) — 2026-05-11
Sysmon EventID 10 으로 다시 재현해 원인을 좁힌 보고.

| 룰 | 4.7.5 (`if_sid`) | 4.9.0 (`if_sid`) | 4.9.0 (`if_group`) |
|---|---|---|---|
| 100021 (커스텀, 부모 61612) | ✅ 1,032건 | ❌ 0건 | ✅ 11건 |
| 92910 (기본, `if_group` 사용) | — | ✅ 2,454건 | ✅ 2,454건 |

- 4.9.0 에서 기본 Sysmon 룰에 `if_sid` 로 매단 커스텀 룰은 live `analysisd` 에서 발동하지 않는다. `if_group`(`sysmon_event_10`)으로 바꾸면 발동한다 — 문서에 없는 동작 변화.
- `wazuh-logtest` 는 실패하는 `if_sid` 룰에도 "Alert to be generated" 를 표시한다. **logtest 와 실제 분석 결과가 다르다.**

## 이후 다른 사용자들이 확인한 것

- **#36029 댓글 (2026-06-16):** 레벨 0 부모 61612 를 레벨 1 로 올리면 live 에서 `if_sid` 연결이 바로 살아난다. `if_group` 은 계속 정상, logtest 는 계속 `if_sid` 를 통과시킨다 → **레벨 0(알럿을 남기지 않는) 부모가 live 상관분석에서 이어지지 않는 문제**로 보인다.
- **[wazuh/wazuh#38098](https://github.com/wazuh/wazuh/issues/38098) (2026-07-30, #35707 인용):** EventID 13 과 11(FileCreate)에서 같은 증상을 재현. 이쪽은 `if_sid=61615` 뿐 아니라 **`if_group=sysmon_event_13` 도 실패**했다고 보고 → EventID 13 에는 `if_group` 우회가 통하지 않을 수 있다.

## 5편 기록에 대한 정정

- 5편에서 61600 의 `^INFORMATIONS$` (실제 값은 `INFORMATION`) 를 원인으로 짚었지만, 고친 뒤에도 알럿은 돌아오지 않았다. 위 보고들을 보면 병목은 오탈자가 아니라 **레벨 0 부모 체인 처리**일 가능성이 높다.
- 커스텀 룰 100220 을 기본 룰셋 파일(`ruleset/rules/0860-sysmon_id_13.xml`)에 넣고 61600 도 기본 파일을 직접 고쳤는데, 기본 룰셋은 업그레이드 때 덮어써진다. 커스텀은 `etc/rules/local_rules.xml` 에, 기본 룰을 바꿀 때는 `etc/rules/` 에서 `overwrite="yes"` 로 다시 정의해야 한다.

## 다음 시도

1. 4.9.0 에서 증상 재현 (같은 환경임을 먼저 확인)
2. `<if_group>sysmon_event_13</if_group>` 로 커스텀 룰 작성
3. 레벨 0 부모(61600 · 61615)를 `etc/rules/` 에서 `overwrite="yes"` 로 레벨 1 로
4. 최신 Wazuh 릴리스에서 같은 테스트
5. 결과를 #35707 에 댓글로 남김 (어느 방법이 EventID 13 에 통하는지)

검증은 logtest 가 아니라 실제 이벤트와 live `alerts.json` 으로 한다.
