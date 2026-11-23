# 참고 자료 목록

SOC · 탐지 엔지니어링 · 네트워크 보안 · 보안 ML · 클라우드 보안 공부에 쓰는 자료 모음. (2026-11-23 정리)

**쓰는 법:** 처음부터 끝까지 읽지 않는다. 프로젝트에서 막힌 개념이 생기면 → 해당 장만 읽고 → 덮고 백지에 설명 → 틀린 것만 카드로 만든다.
남의 노트를 옮겨 적지 않는다. ⭐ 표시가 우선순위.

---

## 1. 탐지 룰 쓸 때 순서대로 여는 곳

| 순서 | 알고 싶은 것 | 자료 |
|---|---|---|
| ① | 공격이 뭐고 어떤 로그가 남나 | ⭐ [MITRE ATT&CK](https://attack.mitre.org/) — 기법 페이지 아래 **Detection** 항목 (현재 v20.1: Defense Evasion → Stealth / Defense Impairment로 분리) |
| ② | 남들은 어떻게 탐지하나 | ⭐ [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) — `rules/windows/process_creation/` 등 |
| ③ | 이벤트 번호와 필드 의미 | [Ultimate Windows Security — Security Log Encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/) · [Microsoft Sysmon 문서](https://learn.microsoft.com/sysinternals/downloads/sysmon) |
| ④ | Wazuh 문법 | ⭐ [Wazuh 문서 — Rules syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html) (상단에서 **버전을 4.9로** 바꾸고 볼 것) |
| ⑤ | 정규식 시험 | [regex101](https://regex101.com/) — Flavor를 **PCRE2**로 |

**주의:** 필드 이름은 문서보다 내 `archives.json`이 정답 (`CommandLine` → `win.eventdata.commandLine`).

## 2. 룰 예제 · 도구

| 자료 | 용도 |
|---|---|
| ⭐ [Wazuh 기본 룰셋](https://github.com/wazuh/wazuh/tree/v4.9.0/ruleset/rules) | `0595-win-sysmon_rules.xml`(부모 그룹 `sysmon_event1` 등), `0580-win-security_rules.xml` |
| [SOCFortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) | 커뮤니티 Sysmon용 Wazuh 룰 — 실무 스타일 |
| [sigconverter.io](https://sigconverter.io/) | Sigma → 여러 SIEM 문법 비교 (Wazuh 변환은 약함, 그대로 믿지 말 것) |
| [MITRE CAR](https://car.mitre.org/) | 기법별 탐지 분석 예시 |
| ⭐ [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | 기법별 재현 명령 → 실로그 만들기 (`Invoke-AtomicTest <ID> -ShowDetailsBrief`로 목록 먼저) |
| ⭐ [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | ATT&CK 기법별 **실제 공격 Windows 로그** (구 Mordor) — 내가 통제하지 않은 데이터로 룰 검증 |
| [Elastic detection-rules](https://github.com/elastic/detection-rules) · [Splunk Security Content](https://research.splunk.com/) | 벤더 룰의 설명 · 오탐 · 테스트 작성 방식 본보기 |
| 책 『Practical Threat Detection Engineering』 (Packt) | 탐지 엔지니어링 전체 흐름: 요구사항 → 개발 → 테스트 → 유지보수 |

## 3. SOC · 탐지 엔지니어링 자료 목록 (북마크용)

| 자료 | 내용 |
|---|---|
| ⭐ [st0pp3r/awesome-detection-engineer](https://github.com/st0pp3r/awesome-detection-engineer) | 탐지 룰 · 로그 설정 · 공격 샘플 · Sigma/SIEM 연습 랩 · 책 · 블로그 (업데이트가 1년 넘게 멈춤, 일부 링크 죽었을 수 있음) |
| [st0pp3r/awesome-soc-analyst](https://github.com/st0pp3r/awesome-soc-analyst) | SOC 분석가용 — 사고 조사 참고 자료 |
| [LetsDefend/awesome-soc-analyst](https://github.com/LetsDefend/awesome-soc-analyst) | 연습 랩, 분석 도구 |
| [0x4D31/awesome-threat-detection](https://github.com/0x4D31/awesome-threat-detection) | 위협 탐지 · 헌팅, Boss of the SOC 데이터셋, detection-as-code |
| [DXC-0/soc-ressources](https://github.com/TheCyberArcher/SOC-Ressources) | KQL · SPL 헌팅 쿼리 모음 |

## 4. 보안 기초 이론 (대학 강의)

| 자료 | 내용 |
|---|---|
| ⭐ [cs161-staff/textbook](https://github.com/cs161-staff/textbook) ([웹으로 보기](https://textbook.cs161.org/)) | UC 버클리 CS161 공식 교재 — 암호, 메모리 안전성, **네트워크**, 원리 |
| ⭐ [alinush/6.858-lecture-notes](https://github.com/alinush/6.858-lecture-notes) | MIT 6.858 컴퓨터 시스템 보안 강의노트 + 기출 퀴즈 (Kerberos, 웹 보안, ROP) |
| [saligrama/Stanford-CS-Notes](https://github.com/saligrama/Stanford-CS-Notes) | 스탠퍼드 학생 노트 — CS155 컴퓨터·네트워크 보안 포함 ([공식 사이트](https://cs155.stanford.edu/)) |
| [prosyslab-classroom/cs348-information-security](https://github.com/prosyslab-classroom/cs348-information-security) | KAIST CS348 정보보호개론 (차상길 · 강민석 교수 노트 기반) |
| [lifeasageek/snu-software-security-public](https://github.com/lifeasageek/snu-software-security-public) | 서울대 소프트웨어 보안 수업 (취약점 · 익스플로잇 쪽) |
| [EnzoMassyle/CS161-computer-security-notes](https://github.com/EnzoMassyle/CS161-computer-security-notes) | 버클리 CS161 학생 노트 — TLS, 침입 탐지, 방화벽 |
| [PranavEranki/Berkeley-Coursework](https://github.com/PranavEranki/Berkeley-Coursework) | 버클리 CS161 · 188(AI) 등 전공 노트 |
| [ThothLogos/mit-6.858-notes](https://github.com/ThothLogos/mit-6.858-notes) · [Faaizz/computer_systems_security_MIT](https://github.com/Faaizz/computer_systems_security_MIT) | MIT 6.858 노트 · 실습 |
| [SoftSec-KAIST/Fuzzing-Survey](https://github.com/SoftSec-KAIST/Fuzzing-Survey) | KAIST 차상길 교수 연구실 퍼징 서베이 (읽을거리) |
| [wanseob/kaist-cs496-2023-fall](https://github.com/wanseob/kaist-cs496-2023-fall) | KAIST 영지식증명 (암호 심화) |

## 5. 보안 + ML

| 자료 | 내용 |
|---|---|
| ⭐ [fabriciojoc/ml-cybersecuritiy-course](https://github.com/fabriciojoc/ml-cybersecuritiy-course) | 보안 데이터에 ML 적용 입문 — 데이터셋 → 특징 → 모델 → **평가** (ml_detection 오탐 · 기저율 문제와 연결) |
| [albahnsen/ML_SecurityInformatics](https://github.com/albahnsen/ML_SecurityInformatics) | 응용 ML 단기 강의 — 침입 탐지, 피싱, 사기 탐지 |
| [fisher85/ml-cybersecurity](https://github.com/fisher85/ml-cybersecurity) | 웹 공격 탐지 Colab, ML IDS 적대적 우회 |
| [Billy1900/Awesome-AI-for-cybersecurity](https://github.com/Billy1900/Awesome-AI-for-cybersecurity) | 네트워크 · 엔드포인트 · 앱 · 사용자 행위별 AI 보안 목록 |
| [lakshyaag/Stanford-CS229](https://github.com/lakshyaag/Stanford-CS229) · [az9713/cs229-machine-learning-notes](https://github.com/az9713/cs229-machine-learning-notes) | 스탠퍼드 CS229 노트 — 필요한 장만 (IsolationForest · LOF · 평가 지표) |

## 6. 클라우드 보안

| 자료 | 내용 |
|---|---|
| [InsooSong/aws-cloud-security](https://github.com/InsooSong/aws-cloud-security) | 45일 7단계: IAM → 네트워크 → 로깅 → 위협 탐지 → 멀티 계정 → 자동화 |
| [kinza-cloud/cloud-security-journey](https://github.com/kinza-cloud/cloud-security-journey) | CloudTrail · GuardDuty · KMS · WAF · Security Hub 서비스별 노트 |
| ⭐ [nafeesnazzim/cyber-security-labs](https://github.com/nafeesnazzim/cyber-security-labs) | 38주 로드맵 — AWS + 위협 헌팅 (CloudTrail · GuardDuty · Athena) |
| [jassics/awesome-aws-security](https://github.com/jassics/awesome-aws-security) | AWS 보안 자료 목록 |

## 7. 한국어 자료 (용어 확인용 — 개인 기록이라 품질 편차 있음)

| 자료 | 내용 |
|---|---|
| [nb02079-ai/network-security-notes](https://github.com/nb02079-ai/network-security-notes) | 네트워크 · 보안 교육 필기 — 라우팅, VPN, ACL, 방화벽, IDS/IPS, 웹 실습 |
| [HyungminYoon1/internet-security-study](https://github.com/HyungminYoon1/internet-security-study) | 인터넷보안 개념 · 사건 분석 · 60분 모의고사 |
| [SeryeongK/security-study](https://github.com/SeryeongK/security-study) | 문제마다 "어떻게 막을지"까지 정리 |
| [merakiki0514/infosec-exam-study](https://github.com/merakiki0514/infosec-exam-study) | 정보보안기사 실기 |

---

## 우선순위

1. **이번 주:** OTRF/Security-Datasets로 `detection/rules`의 18개 룰 시험
2. **이론 공백이 생길 때:** CS161 교재에서 해당 장만
3. **ML 복습:** fabriciojoc의 평가 장
4. **클라우드 탐지:** nafeesnazzim의 헌팅 파트
5. 나머지 목록은 북마크만 — 필요할 때 찾기

자료는 몇 년 된 것도 있다. 원리는 그대로지만 도구 버전과 ATT&CK ID는 바뀌었을 수 있음 (예: T1070.001 → T1685.005).
