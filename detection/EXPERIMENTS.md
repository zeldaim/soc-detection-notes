# Reproducible experiments

Each experiment has a **hypothesis**, the **exact steps**, what result would **confirm or reject** it, and its **status**.
If you run one, please post the result with the [live Wazuh result](https://github.com/zeldaim/soc-detection-notes/issues/new?template=live-wazuh-result.yml) issue form —
a rejected hypothesis is as useful as a confirmed one.

Ground rules: lab VMs only · snapshot first · judge by live `alerts.json`, **never by `wazuh-logtest` alone** (see EXP-03).

---

<a id="exp-01"></a>
## EXP-01 · Do the rules catch real attack logs they were not written from?

**Status:** ✅ reproducible, runs in CI (`public-real-logs` job)
**Needs:** Python 3.10+, `pip install -r requirements.txt`, internet

**Hypothesis.** Rules tested only on synthetic events (written by the same person as the rules) will miss real tool output.

**Steps**
```bash
cd detection/tools
python fetch_public_evtx.py build     # downloads samples listed in public_evtx_manifest.json → tests/*/tp_pub_*.jsonl
python run_tests.py --no-write        # tp incl. public real logs
python corpus_scan.py                 # all 278 files of EVTX-ATTACK-SAMPLES × 18 rules
python corpus_fn.py                   # rule-independent regex "answer key" → which real attacks did the rules miss?
```

**Result (2026-12-21).** Before tuning 17/24 public tests passed; 7 real attacks were missed, 6 fixed → 23/24.
12/18 rules fire on real attack logs; 6 have no matching sample in the corpus. Details: [rules/README.md](rules/README.md), [TUNING_LOG.md](rules/TUNING_LOG.md).

**Caveats.** Fixes were made on the same corpus, so post-fix numbers are optimistic. The corpus is attacks only → says nothing about false positives (EXP-04).
Judged by the Python Sigma evaluator, not by a Wazuh manager.

---

<a id="exp-02"></a>
## EXP-02 · Does a custom rule lose to a stock *sibling* rule?

**Status:** 🔬 open — needs someone with Wazuh 4.9 + a Windows/Sysmon agent
**Needs:** Wazuh 4.9.x manager (Docker single-node is fine), Windows VM with Sysmon + Wazuh agent

**Background.** In Wazuh's rule tree, once a parent matches, its children are tried in load order and the **first matching child wins**;
one event → at most one alert. Stock rules (`ruleset/rules/`) load before custom ones (`etc/rules/`).
Two rules in this repo watch exactly the same registry keys as stock rules under the same parent group `sysmon_event_13`:

| This repo | Watches | Stock sibling (v4.9.0 `0860-sysmon_id_13.xml`) |
|---|---|---|
| 100303 T1547.001 | `...\CurrentVersion\Run\` | **92300** (level 0) → 92301/92302/92303 |
| 100317 T1548.002 | `Classes\ms-settings\shell\open\command\` | **92304** (level 6) |

**Hypothesis.** For a `reg add ...\Run` event, 92300 matches first, the engine descends into 92302 (*"modified using reg.exe"*, level 6)
and **100303 is never evaluated**. From the console this looks identical to "100303 did not match".
Suggested by a comment on [wazuh/wazuh#38098](https://github.com/wazuh/wazuh/issues/38098); not yet verified.
`wazuh_parity.py` evaluates each rule alone, so it **cannot** detect this.

**Steps**
1. Load `rules/wazuh/0910-attack_detection_rules.xml` into `/var/ossec/etc/rules/`, enable `<logall_json>yes</logall_json>`, restart.
2. **A — overlapping key:** on the agent, `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v ZEN /d C:\Users\Public\zen.exe /f`
3. **B — non-overlapping key:** temporarily add a test rule identical to 100303 but matching `\\+Software\\+ZENTEST\\+Run\\+`, then
   `reg add HKCU\Software\ZENTEST\Run /v ZEN /d C:\Users\Public\zen.exe /f`
4. For each: `grep ZEN /var/ossec/logs/alerts/alerts.json | grep -o '"rule":{[^}]*"id":"[0-9]*"'` and confirm the event is in `archives.json`.
5. Clean up: `reg delete ... /v ZEN /f`.

**Interpretation**

| A fires | B fires | Conclusion |
|---|---|---|
| 92302 (not 100303) | test rule ✅ | **sibling competition confirmed** — chain works, ordering is the problem |
| nothing | nothing | the chain itself is broken → EXP-03 |
| 100303 ✅ | ✅ | hypothesis rejected — custom rules are evaluated despite stock siblings |

**Candidate fixes to compare afterwards:** chain under the stock rule (`<if_sid>92300</if_sid>`), redefine the stock rule with
`overwrite="yes"`, or use the stock alert as parent (`<if_sid>92302</if_sid>` — but that misses non-reg.exe writers such as PowerShell `Set-ItemProperty`).

---

<a id="exp-03"></a>
## EXP-03 · Do `if_sid` children of level-0 parents fail in live analysisd?

**Status:** 🔬 reported upstream — [wazuh/wazuh#35707](https://github.com/wazuh/wazuh/issues/35707), [#36029](https://github.com/wazuh/wazuh/issues/36029), related [#38098](https://github.com/wazuh/wazuh/issues/38098)
**Needs:** same as EXP-02

**Observed (Sysmon EventID 10, 4.9.0):** a custom rule with `<if_sid>61612</if_sid>` → 0 alerts live; same rule with
`<if_group>sysmon_event_10</if_group>` → fires; `wazuh-logtest` reports "Alert to be generated" for **both**.
A commenter on #36029 found that raising the level-0 parent 61612 to level 1 makes `if_sid` work. #38098 reports EventID 13 and 11 fail even with `if_group`.

**Steps**
1. Custom rule A: `<if_sid>61615</if_sid>` (Sysmon 13), rule B: `<if_group>sysmon_event_13</if_group>`, both on a key **no stock rule watches** (avoid EXP-02).
2. Trigger once, check `alerts.json`.
3. Redefine 61600 and 61615 in `etc/rules/` with `overwrite="yes"` and `level="1"`, restart, trigger again.
4. Repeat on the latest Wazuh release.

**Record:** Wazuh version, which of A/B fired before/after step 3, and whether `wazuh-logtest` agreed.

The full 6-part investigation that led here (Korean): [T1547-persistence/](T1547-persistence/).

---

<a id="exp-04"></a>
## EXP-04 · False-positive baseline

**Status:** 🔬 open — help wanted (anyone with a normal Windows workstation and Sysmon)
**Needs:** 24h of benign Sysmon + Security logs. No lab, no attacks.

**Steps**
1. Use the machine normally for a day (browser, updates, Office, dev tools).
2. Export: `wevtutil epl Microsoft-Windows-Sysmon/Operational sysmon.evtx` and `wevtutil epl Security security.evtx` (admin).
3. `python detection/tools/hunt.py sysmon.evtx security.evtx --json > fp.json`
4. Report per rule: count and the benign program responsible — **do not attach raw logs** (they contain user names, hostnames, SIDs).

Every hit is a candidate false positive; the fix goes into [TUNING_LOG.md](rules/TUNING_LOG.md) with a `tn_real` test so it stays fixed.
