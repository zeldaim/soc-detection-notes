# SOC Detection Notes — tested ATT&CK rules for Wazuh & Sigma

[![detection-ci](https://github.com/zeldaim/soc-detection-notes/actions/workflows/detection-ci.yml/badge.svg)](https://github.com/zeldaim/soc-detection-notes/actions/workflows/detection-ci.yml)
![rules](https://img.shields.io/badge/ATT%26CK%20rules-18-blue)
![public real-log tests](https://img.shields.io/badge/public%20real--log%20tests-23%2F24-brightgreen)
![live Wazuh](https://img.shields.io/badge/live%20Wazuh%20verified-0%2F18-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)

> 한국어: [README.ko.md](README.ko.md) — the full lab write-ups and troubleshooting logs are in Korean.

**18 Windows ATT&CK detection rules written in Sigma, translated to Wazuh 4.9 XML, and tested against other people's real attack logs —
with every gap written down.** Plus a one-command tool to run them on your own `.evtx` files.

Most rule repos tell you a rule *exists*. This one tells you **how far each rule has actually been verified**, and gives you the scripts
to reproduce every number.

## Quick start (no SIEM needed)

```bash
git clone https://github.com/zeldaim/soc-detection-notes && cd soc-detection-notes
pip install -r requirements.txt

cd detection/tools
python run_tests.py --no-write          # 58 tp/tn test files in git (81 after fetch_public_evtx.py build), expect "실패 0"
python wazuh_parity.py                  # same events → Sigma vs Wazuh XML must agree (0 mismatches)
python wazuh_tree_sim.py                # push events through all 4,481 stock Wazuh 4.9 rules: does OUR rule alert?
python hunt.py C:\path\to\Sysmon.evtx   # run the 18 rules on YOUR logs
```

`hunt.py` reads raw `.evtx`, Wazuh `archives.json` / `alerts.json`, or a folder of them, and prints which rules fired with sample events
(`--json` for pipelines; exit code 1 when something fired):

```
1 event scanned · 18 rules · 1 fired

[    high]     1  Suspicious LSASS Process Access  (T1003.001)
              {"SourceImage": "C:\\Users\\IEUser\\Desktop\\mimikatz_trunk\\Win32\\mimikatz.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010", ...}
```
*(output on a public mimikatz sample from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES))*

## The rules

| ATT&CK | Rule | Level | Real attack logs |
|---|---|---|---|
| T1003.001 | LSASS dump via comsvcs.dll MiniDump | critical | ✅ |
| T1003.001 | Suspicious LSASS process access | high | ✅ |
| T1021.002 | PsExec service named pipe | medium | ✅ |
| T1053.005 | Scheduled task with suspicious action | medium | ✅ |
| T1059.001 | PowerShell encoded command | high | ✅ |
| T1087.002 | Domain admin / DC discovery | medium | ❔ no public sample |
| T1098 | Member added to local Administrators | high | ✅ |
| T1105 | certutil download | high | ✅ |
| T1110.001 | Windows brute force from one source (correlation) | high | ❔ no public sample |
| T1136.001 | Local user account created | medium | ✅ |
| T1218.005 | mshta remote / inline script | high | ✅ |
| T1490 | Shadow copy / backup catalog deletion | critical | ✅ |
| T1543.003 | Service with suspicious ImagePath | high | ✅ |
| T1547.001 | Run key persistence to user-writable path | medium | ✅ |
| T1548.002 | UAC bypass via ms-settings (fodhelper) | high | ❔ no public sample |
| T1558.003 | Kerberoasting (RC4 service ticket) | high | ❔ no public sample |
| T1685.005 | Event log cleared with wevtutil | high | ❔ no public sample |
| T1685 | Defender disabled / excluded via PowerShell | high | ❔ no public sample |

Sigma originals: [`detection/rules/sigma/`](detection/rules/sigma/) · Wazuh XML (IDs 100300–100318): [`detection/rules/wazuh/0910-attack_detection_rules.xml`](detection/rules/wazuh/0910-attack_detection_rules.xml) ·
ATT&CK v20.1 IDs (T1070.001 → T1685.005, T1562.001 → T1685).

## How far is each rule verified?

| Stage | What it proves | Status |
|---|---|---|
| 1. `sigma check` | syntax, valid ATT&CK tags | ✅ 0 errors |
| 2. Synthetic tp/tn | the logic does what I intended (filters included) | ✅ 56 files |
| 3. Sigma ↔ Wazuh parity | nothing broke while translating to XML — on values **as the manager decodes them** (`\\`, `\"`, severityValue) | ✅ 0 mismatches (found and fixed 2 quote-escaping bugs) |
| 3b. **Wazuh rule-tree simulation** | our rule is the one that alerts — not a stock sibling with equal/higher level | ✅ 0 undocumented losses · 1 documented (100301 vs stock 92900) |
| 4a. **Public real attack logs** | catches logs left by real tools, not by me | 🟡 12/18 rules fire · 23/24 tests · 6 rules have no sample |
| 4b. My own lab logs | works with my Sysmon config + agent | ⏳ 0/18 |
| 5. **Live Wazuh manager** | agent → manager → `alerts.json` | ⏳ 0/18 — see [EXP-03](detection/EXPERIMENTS.md#exp-03) |
| 6. False-positive baseline | how noisy on normal activity | ⏳ not measured |

Stage 4a found **7 real attacks the rules missed; 6 were fixed** ([tuning log](detection/rules/TUNING_LOG.md)). Post-fix numbers are
optimistic because the fixes were made on the same corpus — this is stated, not hidden.

## Reproducible experiments

[`detection/EXPERIMENTS.md`](detection/EXPERIMENTS.md) — each with a hypothesis, exact commands and expected output.

| ID | Question | Needs | Status |
|---|---|---|---|
| EXP-01 | Do the rules catch real attack logs they were not written from? | Python only | ✅ reproducible in CI |
| EXP-02 | Does a custom Wazuh rule lose to a **stock sibling rule**? | Python only | ✅ answered from source + simulated in CI — my first hypothesis was wrong, [correction](detection/EXPERIMENTS.md#exp-02) |
| EXP-03 | Do `if_sid` children of **level-0 parents** fail in live `analysisd` (but pass `wazuh-logtest`)? | Wazuh 4.9 + Windows VM | 🔬 reported upstream ([#36029](https://github.com/wazuh/wazuh/issues/36029), [#35707](https://github.com/wazuh/wazuh/issues/35707)) |
| EXP-04 | False-positive rate on a normal workday | 24h of benign logs | 🔬 open — help wanted |
| EXP-05 | Do **text embeddings** help (search · grouping · anomaly · obfuscated variants)? | Python, CPU | ✅ [measured](detection/embeddings/README.md): little — but the variant test found 4 rule gaps |

## Contributing

Real logs beat everything here. The most useful contributions, in order:

1. **Run `hunt.py` on your environment and report false positives** → [false-positive issue](https://github.com/zeldaim/soc-detection-notes/issues/new?template=false-positive.yml)
2. **Run EXP-03 (or the EXP-02 live check) on a live Wazuh** and post the result → [live Wazuh result](https://github.com/zeldaim/soc-detection-notes/issues/new?template=live-wazuh-result.yml)
3. **A real log the rules miss** → [missed detection](https://github.com/zeldaim/soc-detection-notes/issues/new?template=missed-detection.yml)
4. New rule = Sigma + Wazuh XML + tp/tn tests → see [CONTRIBUTING.md](CONTRIBUTING.md)

## Repository map

```
detection/
├── rules/sigma/        18 Sigma rules (+1 correlation base rule)
├── rules/wazuh/        same rules as Wazuh 4.9 XML
├── rules/tests/        tp/tn events per rule (format: rules/tests/README.md)
├── embeddings/         embed_lab.py — embeddings vs TF-IDF vs rules, measured (EXP-05)
├── tools/              hunt.py · run_tests.py · wazuh_parity.py · wazuh_tree_sim.py · wazuh_format.py · corpus_*.py · fetch_public_evtx.py
├── EXPERIMENTS.md      reproducible experiments
└── T1547-persistence/  6-part investigation that ended in two upstream Wazuh issues (Korean)
troubleshooting/        SIEM operations incidents: custom rules not firing, disk full, certs… (Korean)
notes/ · references/    course notes and reading lists (Korean)
```

## License

[MIT](LICENSE). Public EVTX samples are **not** redistributed (their source has no license file) — `fetch_public_evtx.py build`
downloads them from the original repository using [`public_evtx_manifest.json`](detection/tools/public_evtx_manifest.json).
