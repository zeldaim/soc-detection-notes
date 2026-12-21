# Do embeddings help a SOC on Windows events? — measured

Four things embeddings are often said to do for a SOC, each measured on this repo's labelled events and compared against
a plain TF-IDF baseline and, where it applies, the 18 Sigma rules. Everything runs locally (ONNX via `fastembed`): no event
text leaves the machine. Full numbers: [RESULTS.md](RESULTS.md). Experiment write-up: [EXP-05](../EXPERIMENTS.md#exp-05).

```bash
pip install -r detection/embeddings/requirements.txt
cd detection/embeddings
python embed_lab.py collect-baseline   # Windows: running processes → .local/ (user/host scrubbed, git-ignored)
python embed_lab.py all                # ~10 min on a laptop CPU, first run downloads 3 models + ATT&CK (~55 MB)
python test_transforms.py              # obfuscation transforms pinned to what really ran on Windows
```

## Results in one table (2026-12-21)

| Use | Best embedding | Plain baseline | Verdict |
|---|---|---|---|
| **Threat-intel search** — event → technique among all 706 ATT&CK v20.1 techniques | hit@1 30% (bge-base) · hit@5 parent 71% | TF-IDF hit@1 **35%** · hit@5 parent 56% | Embeddings lose on the exact answer and win on "suggest 5 candidate families". Use as a suggestion list, never as the label. |
| **Alert grouping** — fewest groups with **zero** groups that mix techniques | 88 → 48 groups (MiniLM, threshold 0.1) | 88 → 53 (TF-IDF, 0.2) | A small, real gain. Every model starts mixing techniques (e.g. Run key + UAC bypass registry writes) as soon as the threshold loosens. |
| **Anomaly detection** — attack process creation vs a normal workstation | ROC AUC 0.72, but **8% detected at 1% false positives** (bge-small) | AUC 0.62, 0% | Ranks attacks higher on average; unusable as an alert source at an operational false-positive rate. |
| **Variant detection** — obfuscated command lines that still run | realistic threshold: rules OR embedding = rules alone (62% before the rule fixes, 100% after) | same | **No gain** once legitimate look-alikes (`schtasks /create`, `vssadmin list`) are in the benign set. |

**The most useful output was not about embeddings.** The variant generator found rule gaps, each confirmed by actually
running the command on Windows 11 (PowerShell 5.1 and 7) with a harmless payload. All four are fixed
([TUNING_LOG](../rules/TUNING_LOG.md)):

| Gap | Before | After | Fix |
|---|---|---|---|
| `-EncodedCommand` prefixes: `-en`, `-enco`, `-encod` … (15 forms run, rule regex knew 4) | 21% | 100% | every prefix of `encodedcommand` (T1059.001 / 100300) |
| en-dash `–enc`, `–ExclusionPath` | 0% | 100% | `(?:-\|/\|–\|—\|―)` like Sigma `windash` (now also supported by `sigma_eval.py`) |
| renamed binary (`C:\Users\Public\x.exe -enc …`) | 7% | 100% | new rule **T1036.003** / 100319 on `OriginalFileName` — also fired on 2 real public attack logs the old rules missed |
| `Add-MpPreference  -ExclusionPath` (two spaces) | 96% | 100% | regex with `\s` (T1685 / 100314) |

**100% here is not "cannot be evaded".** The variants are the ones I designed, and the rules were fixed against exactly
those transforms — so the "after" column shows the gaps are closed, not that the rules are robust to obfuscation in general.
The fixes changed nothing else on 37,364 public events (no regression, no new false positive).

## How the measurements avoid fooling themselves

Each of these changed a result during development; the published numbers have all of them in place.

- **Only real attack events are labelled as attacks.** A tp file also holds context events (parent processes, unrelated
  noise from a public evtx). Events on which the file's own rule does not fire are dropped (20 of 113).
- **Variants must still run.** Every transform was checked on a real host; `test_transforms.py` pins the results.
  An early version put `/` on cmdlet parameters (`Set-MpPreference /DisableRealtimeMonitoring`) — that does not run,
  and it had produced two fake "rule misses".
- **No payload leakage.** A variant is never compared with its source event, nor with any other event carrying the same
  Base64 / URL. Without this, MiniLM "caught" 45% of `-EncodedCommand` variants — by matching an identical payload.
- **Two operating points.** The detection threshold is set so that ≤1% of benign processes alert — once with the benign
  look-alike test events included (realistic) and once with ordinary processes only (optimistic). Both are reported.
- **A larger model was tried** (bge-base, 110M parameters) so that "embeddings don't beat TF-IDF" is not just "the model was tiny".

## Limits — read before quoting a number

- **Small data.** 93 attack events (38 process creations), 120 distinct benign processes from **one** workstation's
  running processes (a snapshot, not history; a non-admin account cannot read SYSTEM processes' command lines).
- **Synthetic events are written by the rule author** and repeat payloads; public real events (37) are reported separately where it matters.
- **Rule numbers on variants measure rule gaps, not embedding quality**, and the variant set is limited to what I knew to
  test. Not tested: parameter aliases (`-drtm`), environment-variable paths, `^` escapes (no tp event uses `cmd /c` unquoted).
- **General-purpose English models.** A model trained on command lines might do better — that is an open question, not a claim.
- Your numbers will differ: the benign baseline is local and never committed.
