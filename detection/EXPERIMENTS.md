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
python corpus_scan.py                 # all 278 files of EVTX-ATTACK-SAMPLES × 19 rules
python corpus_fn.py                   # rule-independent regex "answer key" → which real attacks did the rules miss?
```

**Result (2026-12-21).** Before tuning 17/24 public tests passed; 7 real attacks were missed, 6 fixed → 23/24. After the EXP-05 fixes (2026-12-21) the new T1036.003 rule fires on 2 more public attack logs → 25/26, 13/19 rules.
12/18 rules fire on real attack logs; 6 have no matching sample in the corpus. Details: [rules/README.md](rules/README.md), [TUNING_LOG.md](rules/TUNING_LOG.md).

**Caveats.** Fixes were made on the same corpus, so post-fix numbers are optimistic. The corpus is attacks only → says nothing about false positives (EXP-04).
Judged by the Python Sigma evaluator, not by a Wazuh manager.

---

<a id="exp-02"></a>
## EXP-02 · Does a custom rule lose to a stock *sibling* rule?

**Status:** ✅ answered from the Wazuh source + checked for every rule by `tools/wazuh_tree_sim.py` (runs in CI). Live confirmation still welcome.

**Correction (2026-12-21).** The first version of this experiment claimed *"stock rules are tried before custom ones, so 100303 never
gets evaluated under 92300"*. That was **wrong** and was published before reading the source. What v4.9.0 actually does:

| Step | Behaviour | Source |
|---|---|---|
| attach | `if_group g` → child of **every** rule whose group string contains `g` (case-insensitive **substring**) | `rules_list.c` `_AddtoRule`, `os_regex_match.c` `OS_WordMatch` |
| order | a new child is inserted **before the first sibling with a lower level**; equal level → load order (stock first) | `rules_list.c:227` `_OS_AddRule` |
| evaluate | children tried in that order, **first match wins**, one alert per event | `rules.c:3114` `OS_CheckIfRuleMatch` |

So a custom rule loses only to a sibling with a **higher or equal** level. 100303 (L8) sits *before* 92300 (L0) and 100317 (L12)
before 92304 (L6) — the original hypothesis is rejected for both.

**What the simulation found instead** (all 4,481 stock rules + ours, every test event, values as the manager decodes them):

| Finding | Effect | Status |
|---|---|---|
| 100301 (L12) vs stock **92900** (L12, `0945-sysmon_id_10.xml`, lsass `GrantedAccess 0x1010\|0x40`) — equal level, stock loads first | classic mimikatz `sekurlsa` (0x1010) alerts as 92900, **100301 never appears**; detection itself not lost | documented in `tools/known_overlaps.json` |
| 100304 missed a real public attack (`schtasks … /ru "System"`) and 100303 fired on the OneDrive filter case | Wazuh sees `"` as **`\"`** (the manager JSON-escapes the event XML again, `winevtchannel.c:134`), patterns expected a bare `"` | **fixed**, regression tests `tp_syn_03` added |
| Test events lacked `severityValue`, `level`, `keywords` and kept `-` values | stock parent 61600 (`severityValue ^INFORMATION$`) never matched → no test could reach any Sysmon rule in a real tree | **fixed**: `tools/wazuh_format.py` reproduces the decoder; pinned to a real alert by `test_wazuh_format.py` |

**Reproduce:** `cd detection/tools && python wazuh_tree_sim.py` (downloads the v4.9.0 ruleset once). To see that it catches
competition, set 100317 to `level="3"`: the run fails with *"our 100317 (L3) matches, but 92306 (L12) alerts"*.

**Live check (optional, Wazuh 4.9 + Windows VM):** `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v ZEN /d C:\Users\Public\zen.exe /f`
→ expected alert **100303**, not 92302. Then `mimikatz "sekurlsa::logonpasswords"` → expected **92900**, not 100301.

---

<a id="exp-03"></a>
## EXP-03 · Do `if_sid` children of level-0 parents fail in live analysisd?

**Status:** 🔬 reported upstream — [wazuh/wazuh#35707](https://github.com/wazuh/wazuh/issues/35707), [#36029](https://github.com/wazuh/wazuh/issues/36029), related [#38098](https://github.com/wazuh/wazuh/issues/38098)
**Needs:** Wazuh 4.9.x manager (Docker single-node is fine), Windows VM with Sysmon + Wazuh agent

**Observed (Sysmon EventID 10, 4.9.0):** a custom rule with `<if_sid>61612</if_sid>` → 0 alerts live; same rule with
`<if_group>sysmon_event_10</if_group>` → fires; `wazuh-logtest` reports "Alert to be generated" for **both**.
A commenter on #36029 found that raising the level-0 parent 61612 to level 1 makes `if_sid` work. #38098 reports EventID 13 and 11 fail even with `if_group`.

**Steps**
1. Custom rule A: `<if_sid>61615</if_sid>` (Sysmon 13), rule B: `<if_group>sysmon_event_13</if_group>`, both on a key **no stock rule watches** and at a level above every stock sibling (so EXP-02 ordering cannot interfere — check with `tools/wazuh_tree_sim.py`).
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

---

<a id="exp-05"></a>
## EXP-05 · Do text embeddings help a SOC on these events?

**Status:** ✅ measured on this repo's data (2026-12-21) — tool and full numbers in [`embeddings/`](embeddings/README.md).

**Hypothesis (the common claim):** embeddings help with ① threat-intel search ② alert grouping ③ anomaly detection
④ catching obfuscated variants that regex rules miss.

**Steps:** `pip install -r detection/embeddings/requirements.txt` → `cd detection/embeddings` →
`python embed_lab.py collect-baseline` (Windows) → `python embed_lab.py all`. Three local models (bge-small, bge-base, MiniLM)
against TF-IDF and the rules (18 at the time of the first run).

**Result:**

| Claim | Outcome |
|---|---|
| ① search event → ATT&CK technique (706) | partly: TF-IDF wins hit@1 (35% vs 30%); embeddings win "5 candidate families" (71% vs 56%) |
| ② grouping without mixing techniques | small gain: 88 → 48 groups vs 53 for TF-IDF |
| ③ anomaly detection | rejected as an alert source: AUC 0.72 but 8% detected at 1% false positives |
| ④ obfuscated variants | rejected: at a realistic threshold, rules OR embedding = rules alone |

**What it found instead:** four rule gaps, each confirmed by running the command on Windows 11 (PowerShell 5.1 and 7) with
a harmless payload — 11 of 15 working `-EncodedCommand` prefixes, en-dash switches (0%), renamed binaries (no rule used
`OriginalFileName`), double spaces in `Add-MpPreference`. **All fixed** (new rule T1036.003 for renamed binaries, which also
caught 2 real public attack logs); the fixes changed nothing else on 37,364 public events. See the
[gap table](embeddings/README.md#results-in-one-table-2026-12-21).

**Help wanted:** your own benign baseline (`collect-baseline` as admin, or a Sysmon EID 1 export) — the current one is one
workstation's process snapshot; a security-tuned embedding model.
