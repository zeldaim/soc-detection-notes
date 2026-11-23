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
