#!/usr/bin/env python3
"""
embed_lab.py — do text embeddings actually help a SOC on Windows events? Measured, not assumed.

Four uses that are often claimed for embeddings, each measured on this repo's labelled tp/tn events
and compared against a non-neural baseline (TF-IDF) and, where it applies, against the 18 Sigma rules:

  retrieval   event → which ATT&CK technique? (all 706 techniques of ATT&CK v20.1, hit@1 / hit@5)
  cluster     alert grouping: how many groups, and how many groups MIX techniques (the dangerous error)
  anomaly     process creation: attack vs a normal-workstation baseline (ROC AUC, detection at 1 % false positives)
  variants    obfuscated-but-still-working command lines: who still detects them — rules, embeddings, TF-IDF?

Usage
  python embed_lab.py collect-baseline        # Windows: snapshot of running processes → .local/baseline.jsonl
                                              #          (user / host names scrubbed, never committed)
  python embed_lab.py all                     # run the four experiments, write RESULTS.md
  python embed_lab.py variants --model bge    # one experiment, one model

Everything runs locally (fastembed / ONNX). No event text leaves the machine.
"""
import argparse
import getpass
import glob
import json
import ntpath
import os
import random
import re
import socket
import subprocess
import sys
from collections import Counter, defaultdict

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.normpath(os.path.join(HERE, "..", "tools"))
sys.path.insert(0, TOOLS)
from sigma_eval import load_rules, normalize  # noqa: E402
from wazuh_format import win_event  # noqa: E402

TESTS = os.path.normpath(os.path.join(HERE, "..", "rules", "tests"))
CACHE = os.path.join(HERE, ".cache")
LOCAL = os.path.join(HERE, ".local")
BASELINE = os.path.join(LOCAL, "baseline.jsonl")
ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
MODELS = {"bge": "BAAI/bge-small-en-v1.5", "bge-base": "BAAI/bge-base-en-v1.5", "minilm": "sentence-transformers/all-MiniLM-L6-v2",
          "code": "jinaai/jina-embeddings-v2-base-code"}
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


# =============================================================== events → text
EID_NAME = {("1", SYSMON): "process creation", ("10", SYSMON): "process access", ("13", SYSMON): "registry value set",
            ("17", SYSMON): "named pipe created", ("18", SYSMON): "named pipe connected",
            ("4625", "Security"): "logon failure", ("4720", "Security"): "user account created",
            ("4732", "Security"): "member added to security-enabled local group",
            ("4769", "Security"): "kerberos service ticket requested", ("7045", "System"): "service installed"}
DROP = re.compile(r"(?i)(guid|utctime|hashes|^processid$|^sourceprocessid$|^targetprocessid$|^sourcethreadid$|"
                  r"logonid|^ruleName$|^terminalsessionid$|^keylength$|^transmittedservices$)")
FIRST = ["Image", "SourceImage", "TargetImage", "CommandLine", "ParentImage", "ParentCommandLine", "TargetObject",
         "Details", "GrantedAccess", "PipeName", "ServiceName", "ImagePath", "TargetUserName", "MemberName"]


def event_text(ev):
    """One line an embedding model can read. Same for every model and for TF-IDF."""
    name = EID_NAME.get((ev.get("EventID"), ev.get("Channel")), f"event {ev.get('EventID')}")
    skip = {"EventID", "Channel", "Provider_Name", "Computer"}
    keys = [k for k in FIRST if k in ev] + sorted(k for k in ev if k not in FIRST and k not in skip)
    parts = [f"{k}: {str(ev[k])[:300]}" for k in keys if not DROP.search(k) and str(ev[k]).strip()]
    return f"{name}. " + "; ".join(parts)


def proc_text(ev):
    """Process-creation view used by anomaly/variants: what an analyst reads first."""
    return (f"process creation. Image: {ntpath.basename(ev.get('Image', ''))}; "
            f"ParentImage: {ntpath.basename(ev.get('ParentImage', ''))}; CommandLine: {ev.get('CommandLine', '')}")


def load_tests(rules):
    """→ list of dict(stem, technique, kind, source, ev), plus how many tp context events were dropped.

    A tp file holds the attack event AND context events around it (parent processes, unrelated noise from the same
    public evtx). Only events on which the file's own rule fires are labelled as the attack; the rest are dropped so
    that no experiment is scored on mislabelled events. For a correlation rule, its base rule decides."""
    by = {r.stem: r for r in rules}
    named = {r.name: r for r in rules if r.name}

    def trigger(stem, ev):
        r = by.get(stem)
        if r is None:
            return True
        if r.correlation:
            return any(named[n].match(ev) for n in r.correlation.get("rules", []) if n in named)
        return r.match(ev)
    out, dropped = [], 0
    for d in sorted(glob.glob(os.path.join(TESTS, "T*"))):
        stem = os.path.basename(d)
        tech = stem.split("_")[0]
        for f in sorted(glob.glob(os.path.join(d, "*.jsonl"))):
            base = os.path.basename(f)
            kind, source = base.split("_")[0], base.split("_")[1]          # tp/tn, syn/pub/real
            for line in open(f, encoding="utf-8"):
                if line.strip():
                    n = normalize(json.loads(line))
                    if n and kind == "tp" and not trigger(stem, n[0]):
                        dropped += 1
                    elif n:
                        out.append({"stem": stem, "technique": tech, "kind": kind, "source": source,
                                    "file": f"{stem}/{base}", "ev": n[0]})
    return out, dropped


def load_baseline(path):
    if not os.path.exists(path):
        return []
    evs = []
    for line in open(path, encoding="utf-8"):
        if line.strip():
            n = normalize(json.loads(line))
            if n:
                evs.append(n[0])
    return evs


# =============================================================== embedders
class Embedder:
    def __init__(self, key):
        from fastembed import TextEmbedding
        self.key, self.name = key, MODELS[key]
        self.m = TextEmbedding(self.name, cache_dir=os.path.join(CACHE, "models"))

    def _unit(self, it):
        x = np.array(list(it), dtype=np.float32)
        return x / np.clip(np.linalg.norm(x, axis=1, keepdims=True), 1e-9, None)

    def docs(self, texts):
        return self._unit(self.m.passage_embed(texts) if hasattr(self.m, "passage_embed") else self.m.embed(texts))

    def queries(self, texts):
        return self._unit(self.m.query_embed(texts) if hasattr(self.m, "query_embed") else self.m.embed(texts))


class Tfidf:
    """Baseline. analyzer='char_wb' for command lines (robust to small edits), 'word' for prose retrieval."""
    def __init__(self, analyzer):
        self.key, self.name, self.analyzer = f"tfidf-{analyzer}", f"TF-IDF ({analyzer})", analyzer
        self.v = None

    def fit(self, texts):
        from sklearn.feature_extraction.text import TfidfVectorizer
        kw = {"analyzer": "char_wb", "ngram_range": (2, 5), "lowercase": True} if self.analyzer == "char" else \
             {"analyzer": "word", "ngram_range": (1, 2), "lowercase": True, "stop_words": "english", "sublinear_tf": True}
        self.v = TfidfVectorizer(**kw).fit(texts)
        return self

    def docs(self, texts):
        x = self.v.transform(texts).toarray().astype(np.float32)
        return x / np.clip(np.linalg.norm(x, axis=1, keepdims=True), 1e-9, None)

    queries = docs


def make(key, corpus_for_tfidf):
    return Tfidf(key.split("-")[1]).fit(corpus_for_tfidf) if key.startswith("tfidf") else Embedder(key)


# =============================================================== 1. retrieval (threat-intel search)
def attack_kb():
    path = os.path.join(CACHE, "enterprise-attack.json")
    if not os.path.exists(path):
        import urllib.request
        os.makedirs(CACHE, exist_ok=True)
        print("downloading ATT&CK STIX bundle (~55 MB) …", file=sys.stderr)
        urllib.request.urlretrieve(ATTACK_URL, path)
    b = json.load(open(path, encoding="utf-8"))
    version = next((o.get("x_mitre_version") for o in b["objects"] if o.get("type") == "x-mitre-collection"), "?")
    kb = []
    for o in b["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        if "windows" not in [p.lower() for p in o.get("x_mitre_platforms", ["windows"])]:
            pass                                    # keep all platforms: a real KB is not pre-filtered for you
        tid = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        desc = re.sub(r"\(Citation:[^)]*\)", "", o.get("description", ""))
        desc = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", desc)
        kb.append((tid, f"{tid} {o['name']}. {desc[:1500]}"))
    return version, kb


def exp_retrieval(models, data):
    version, kb = attack_kb()
    ids = [t for t, _ in kb]
    tp = [d for d in data if d["kind"] == "tp"]
    q = [event_text(d["ev"]) for d in tp]
    rows = []
    for key in models:
        m = make(key, [t for _, t in kb] + q)
        K, Q = m.docs([t for _, t in kb]), m.queries(q)
        rank = np.argsort(-(Q @ K.T), axis=1)
        res = defaultdict(lambda: [0, 0, 0, 0.0, 0])                     # n, hit1, hit5, mrr, hit5_parent
        for i, d in enumerate(tp):
            order = [ids[j] for j in rank[i]]
            pos = order.index(d["technique"]) + 1
            parent_pos = next(k for k, t in enumerate(order, 1) if t.split(".")[0] == d["technique"].split(".")[0])
            for grp in ("all", "public" if d["source"] == "pub" else "synthetic"):
                r = res[grp]
                r[0] += 1; r[1] += pos == 1; r[2] += pos <= 5; r[3] += 1 / pos; r[4] += parent_pos <= 5
        rows.append((m.name, {g: (n, h1 / n, h5 / n, mrr / n, p5 / n) for g, (n, h1, h5, mrr, p5) in res.items()}))
    return {"version": version, "kb": len(kb), "rows": rows}


# =============================================================== 2. clustering (alert grouping)
def exp_cluster(models, data):
    from sklearn.cluster import AgglomerativeClustering
    from sklearn.metrics import adjusted_rand_score
    # T1036.003 test events are a renamed tool doing ANOTHER technique (T1003, T1059, T1087) — two true labels each.
    # Grouping one with its other technique is not an error, so they are left out of this metric only.
    tp = [d for d in data if d["kind"] == "tp" and d["technique"] != "T1036.003"]
    texts = [event_text(d["ev"]) for d in tp]
    labels = [d["technique"] for d in tp]
    out = []
    for key in models:
        m = make(key, texts)
        X = m.docs(texts)
        sweep = []
        for th in (0.05, 0.1, 0.15, 0.2, 0.3, 0.4, 0.5):
            cl = AgglomerativeClustering(n_clusters=None, metric="cosine", linkage="average",
                                         distance_threshold=th).fit_predict(X)
            groups = defaultdict(set)
            for c, lab in zip(cl, labels):
                groups[c].add(lab)
            mixed = [sorted(g) for g in groups.values() if len(g) > 1]
            sweep.append((th, len(groups), adjusted_rand_score(labels, cl), len(mixed), mixed[:3]))
        out.append((m.name, sweep))
    return {"n": len(tp), "techniques": len(set(labels)), "rows": out}


# =============================================================== 3/4 shared: process-creation sets
def proc_sets(data, baseline):
    tp = [d for d in data if d["kind"] == "tp" and d["ev"].get("EventID") == "1" and d["ev"].get("Channel") == SYSMON]
    benign = [e for e in baseline] + [d["ev"] for d in data if d["kind"] == "tn" and d["ev"].get("EventID") == "1"]
    seen, ben, n_base = set(), [], 0
    for k, e in enumerate(benign):                     # exact duplicates (10× svchost -k …) would fake 0-distance
        t = proc_text(e)
        if t not in seen:
            seen.add(t); ben.append(e); n_base += k < len(baseline)
    return tp, ben, n_base


def knn_score(Q, B, k=5, exclude_self=False):
    s = Q @ B.T
    if exclude_self:
        np.fill_diagonal(s, -1)
    top = -np.sort(-s, axis=1)[:, :k]
    return 1 - top.mean(axis=1)                        # distance from the normal crowd: high = unusual


def exp_anomaly(models, data, baseline, rules):
    from sklearn.metrics import roc_auc_score
    tp, ben, n_base = proc_sets(data, baseline)
    if len(ben) < 30:
        return {"skipped": f"only {len(ben)} benign process events — run `collect-baseline` first"}
    at, bt = [proc_text(d["ev"]) for d in tp], [proc_text(e) for e in ben]
    byrule = {r.stem: r for r in rules}
    rule_tp = sum(byrule[d["stem"]].match(d["ev"]) for d in tp) / len(tp)
    rule_fp = sum(any(r.match(e) for r in rules) for e in ben)
    rows = []
    for key in models:
        m = make(key, at + bt)
        A, B = m.docs(at), m.docs(bt)
        sa, sb = knn_score(A, B), knn_score(B, B, exclude_self=True)
        y = np.r_[np.ones(len(sa)), np.zeros(len(sb))]
        auc = roc_auc_score(y, np.r_[sa, sb])
        thr1, thr5 = np.quantile(sb, 0.99), np.quantile(sb, 0.95)
        missed = [tp[i]["file"] for i in np.argsort(sa)[:3]]
        rows.append((m.name, auc, float((sa > thr1).mean()), float((sa > thr5).mean()), missed))
    return {"attack": len(tp), "benign": len(ben), "rule_tp": rule_tp, "rule_fp": rule_fp, "rows": rows}


# =============================================================== 4. variants
SYS32 = r"C:\Windows\System32"
FULL = {"powershell": SYS32 + r"\WindowsPowerShell\v1.0\powershell.exe"}
# powershell.exe (5.1) matches any unambiguous prefix; for pwsh (7) only the aliases its documentation lists are used
PS_ABBR = [("encodedcommand", ["-e", "-ec", "-en", "-enc", "-EncodedCommand"]), ("noprofile", ["-nop", "-NoProfile", "-noprof"]),
           ("windowstyle", ["-w", "-win", "-WindowStyle"]), ("noninteractive", ["-noni", "-NonInteractive"]),
           ("executionpolicy", ["-ep", "-ex", "-exec", "-ExecutionPolicy"])]
PWSH_OK = {"-e", "-ec", "-encodedcommand", "-nop", "-noprofile", "-w", "-windowstyle", "-noni", "-noninteractive",
           "-ep", "-ex", "-executionpolicy"}
PS_VALUE = ("-w", "-wi", "-win", "-window", "-windowstyle", "-ep", "-ex", "-exe", "-exec", "-executionpolicy", "-ve", "-version")


def _exe_switches(base, toks):
    """indexes of the tokens that are powershell.exe's OWN switches (before the command / script / payload)."""
    out, i, expect_value = [], 0, False
    for k, t in enumerate(toks):
        if t.isspace():
            continue
        low = t.lower()
        if expect_value:
            expect_value = False
            continue
        if not t.startswith("-"):
            break                                          # first bare token = the command itself
        out.append(k)
        if low.startswith(("-e", "-c", "-f")) and not low.startswith(("-ex", "-ep")):
            break                                          # -EncodedCommand / -Command / -File: everything after is payload
        expect_value = low in PS_VALUE
    return out
ENC_FORMS = ["-" + "encodedcommand"[:n] for n in range(1, 15)] + ["-ec"]   # all 15 run on PowerShell 5.1 AND 7 (checked)
# each transform: (name, why it still runs on Windows). Checked on Windows 11 with a harmless payload — see README.
TRANSFORMS = {
    "enc_prefix": "every -EncodedCommand form (-e, -en, -enc, -enco … -encodedcommand, -ec): all 15 run on PowerShell 5.1 and 7",
    "case": "exe names, switches and paths are case-insensitive on Windows (payloads/URLs untouched)",
    "spaces": "extra whitespace between arguments is ignored by CommandLineToArgvW and cmd",
    "path": "System32 tools run the same by bare name or full path, with or without .exe",
    "ps_abbrev": "powershell.exe accepts any unambiguous parameter prefix (-e / -ec / -enc …)",
    "windash": "'/' instead of '-' for powershell.exe's own switches and certutil (NOT for cmdlet parameters — that breaks)",
    "endash": "en-dash (U+2013) works for powershell.exe switches and for cmdlet parameters (PowerShell 5.1 and 7)",
    "rename": "binary copied to C:\\Users\\Public\\<random>.exe (T1036.003); OriginalFileName kept if logged",
    "caret": "cmd.exe strips ^ escapes before running an unquoted /c command (DOSfuscation)",
}


def _split(cl):
    m = re.match(r'^\s*("([^"]+)"|(\S+))(.*)$', cl, re.S)
    if not m:
        return None, None, ""
    tok = m.group(1)
    return tok, (m.group(2) or m.group(3)), m.group(4)


def _tokens(rest):
    return re.findall(r'\s+|"[^"]*"|[^\s"]+', rest)


def _base(exe):
    b = ntpath.basename(exe).lower()
    return b[:-4] if b.endswith(".exe") else b


def enc_variants(ev):
    """one variant per -EncodedCommand form (deterministic: every form, not a random sample)."""
    cl = ev.get("CommandLine", "")
    tok, exe, rest = _split(cl)
    if not exe or _base(exe) not in ("powershell", "pwsh"):
        return []
    toks = _tokens(rest)
    k = next((i for i, t in enumerate(toks) if t[:1] in "-/" and t[1:].lower() in [f[1:] for f in ENC_FORMS]), None)
    if k is None:
        return []
    out = []
    for f in ENC_FORMS:
        if f.lower() != toks[k].lower():
            e = dict(ev)
            e["CommandLine"] = tok + "".join(toks[:k]) + f + "".join(toks[k + 1:])
            out.append(e)
    return out


def variant(ev, name, rnd):
    """→ new event dict, or None if the transform does not apply to this command line."""
    cl = ev.get("CommandLine", "")
    tok, exe, rest = _split(cl)
    if not exe:
        return None
    base, e = _base(exe), dict(ev)
    toks = _tokens(rest)
    if name == "case":
        flip = lambda s: "".join(c.upper() if rnd.random() < .5 else c.lower() for c in s)
        new = [flip(t) if t[:1] in "-/" and not re.search(r"https?:|[A-Za-z0-9+/]{20,}", t) else t for t in toks]
        e["CommandLine"] = tok.replace(ntpath.basename(exe), flip(ntpath.basename(exe))) + "".join(new)
    elif name == "spaces":
        if not any(t.isspace() for t in toks):
            return None
        e["CommandLine"] = tok + "".join(" " * rnd.randint(2, 4) if t.isspace() else t for t in toks)
    elif name == "path":
        home = ntpath.dirname(ev.get("Image", "")).lower()
        if not (home.startswith(SYS32.lower()) or home.startswith(r"c:\windows\syswow64")):
            return None                                  # only tools that are on PATH by default
        if "\\" in exe:
            e["CommandLine"] = ntpath.basename(exe)[:-4] + rest if exe.lower().endswith(".exe") else ntpath.basename(exe) + rest
        else:
            e["CommandLine"] = FULL.get(base, f"{SYS32}\\{base}.exe") + rest
    elif name == "ps_abbrev":
        if base not in ("powershell", "pwsh"):
            return None
        changed, new = False, []
        for t in toks:
            low = t.lower().lstrip("-/–")
            hit = next((alts for full, alts in PS_ABBR if t[:1] in "-/–" and len(low) >= 1 and full.startswith(low)
                        and not (low == "e" and full != "encodedcommand")), None)
            if hit:
                cand = [a for a in hit if a.lower() != t.lower() and (base == "powershell" or a.lower() in PWSH_OK)]
                new.append(rnd.choice(cand)); changed = True
            else:
                new.append(t)
        if not changed:
            return None
        e["CommandLine"] = tok + "".join(new)
    elif name == "windash":
        # '/' works for the EXE's own switches only — never for cmdlet parameters inside the PowerShell command
        if base == "certutil":
            idx = [k for k, t in enumerate(toks) if t.startswith("-") and len(t) > 1]
        elif base == "powershell":
            idx = _exe_switches(base, toks)
        else:
            return None
        if not idx:
            return None
        e["CommandLine"] = tok + "".join("/" + t[1:] if k in idx else t for k, t in enumerate(toks))
    elif name == "endash":
        # powershell.exe accepts U+2013 for its own switches, and the PowerShell language treats U+2013 as a dash for
        # cmdlet parameters (both editions). pwsh's own switches: not documented → left alone.
        if base not in ("powershell", "pwsh"):
            return None
        own = set(_exe_switches(base, toks))
        idx = [k for k, t in enumerate(toks) if t.startswith("-") and len(t) > 1 and (base == "powershell" or k not in own)]
        if not idx:
            return None
        e["CommandLine"] = tok + "".join("\u2013" + t[1:] if k in idx else t for k, t in enumerate(toks))
    elif name == "rename":
        new = "C:\\Users\\Public\\" + "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(6)) + ".exe"
        e["CommandLine"] = (f'"{new}"' if tok.startswith('"') else new) + rest
        e["Image"] = new
        if "OriginalFileName" not in e:                          # Sysmon logs it; synthetic events may lack it
            e["OriginalFileName"] = ntpath.basename(ev.get("Image", exe))
    elif name == "caret":
        m = re.match(r"(?is)^(\s*/[ck]\s+)([^\"\s]+)(.*)$", rest)
        if base != "cmd" or not m:
            return None
        word = m.group(2)
        car = "".join(c + ("^" if c.isalpha() and i < len(word) - 1 and rnd.random() < .5 else "")
                      for i, c in enumerate(word))
        e["CommandLine"] = tok + m.group(1) + car + m.group(3)
    if e.get("CommandLine") == cl and name != "rename":
        return None
    return e


def exp_variants(models, data, baseline, rules):
    tp, ben, n_base = proc_sets(data, baseline)
    if len(ben) < 30:
        return {"skipped": f"only {len(ben)} benign process events — run `collect-baseline` first"}
    byrule = {r.stem: r for r in rules}
    rnd = random.Random(20261221)
    var = []                                         # (source index, transform, event)
    for i, d in enumerate(tp):
        for t in list(TRANSFORMS) + ["combo"]:
            if t == "enc_prefix":
                var += [(i, t, v) for v in enc_variants(d["ev"])]
                continue
            if t == "combo":
                e, used = d["ev"], []
                for t2 in TRANSFORMS:
                    if t2 in ("rename", "enc_prefix"):
                        continue
                    v = variant(e, t2, rnd)
                    if v is not None:
                        e, used = v, used + [t2]
                if len(used) >= 2:
                    var.append((i, "combo", e))
            else:
                v = variant(d["ev"], t, rnd)
                if v is not None:
                    var.append((i, t, v))
    masq = byrule.get("T1036.003_renamed_system_binary")       # added after the first run found the rename gap
    rule_hit = [byrule[tp[i]["stem"]].match(v) or bool(masq and masq.match(v)) for i, _, v in var]
    lib_t = [proc_text(d["ev"]) for d in tp]
    ben_t = [proc_text(e) for e in ben]
    var_t = [proc_text(v) for _, _, v in var]
    result = {"tp": len(tp), "benign": len(ben), "variants": len(var), "per_t": Counter(t for _, t, _ in var),
              "n_base": n_base, "n_rules": len({r.stem for r in rules}),
              "rules": {}, "rows": [], "examples": []}
    for t in list(TRANSFORMS) + ["combo"]:
        idx = [k for k, (_, tt, _) in enumerate(var) if tt == t]
        if idx:
            result["rules"][t] = sum(rule_hit[k] for k in idx) / len(idx)
    src_tech = [tp[i]["technique"] for i, _, _ in var]
    for key in models:
        m = make(key, lib_t + ben_t + var_t)
        L, B, V = m.docs(lib_t), m.docs(ben_t), m.docs(var_t)
        tech = np.array([d["technique"] for d in tp])
        # operating point: alert if a variant is closer to a KNOWN attack than 99 % of normal processes are
        thr = float(np.quantile((B @ L.T).max(axis=1), 0.99))
        thr_plain = float(np.quantile((B[:n_base] @ L.T).max(axis=1), 0.99)) if n_base >= 30 else thr
        S = V @ L.T
        sig = [set(re.findall(r"[A-Za-z0-9+/=]{20,}", d["ev"].get("CommandLine", ""))) for d in tp]
        for k, (i, _, _) in enumerate(var):
            S[k, i] = -1                               # leave the source event out: no matching against itself …
            for j in range(len(tp)):                   # … nor against another event carrying the same payload
                if sig[i] & sig[j]:
                    S[k, j] = -1
        best = S.argmax(axis=1)
        same = tech[best] == np.array(src_tech)
        for label, th in (("incl. benign look-alikes", thr), ("ordinary processes only", thr_plain)):
            hit = (S.max(axis=1) > th) & same
            per = {}
            for t in list(TRANSFORMS) + ["combo"]:
                idx = [k for k, (_, tt, _) in enumerate(var) if tt == t]
                if idx:
                    per[t] = float(hit[idx].mean())
            either = [bool(hit[k] or rule_hit[k]) for k in range(len(var))]
            result["rows"].append((f"{m.name} — {label}", th, per, float(np.mean(either))))
    shown = set()                                    # one rule miss per transform (tp events only, never the baseline)
    for k, (i, t, v) in enumerate(var):
        if not rule_hit[k] and t not in shown and t != "combo":
            shown.add(t)
            result["examples"].append((tp[i]["stem"], t, v["CommandLine"][:140]))
    result["rule_either_base"] = float(np.mean(rule_hit))
    return result


# =============================================================== baseline collector
PS = r"""
$p = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine
$p | ConvertTo-Json -Compress -Depth 2
"""


def collect_baseline(out):
    if os.name != "nt":
        sys.exit("collect-baseline reads the Windows process list; run it on a Windows workstation")
    raw = subprocess.run(["powershell", "-NoProfile", "-Command", PS], capture_output=True, text=True,
                         encoding="utf-8", errors="replace", check=True).stdout
    procs = json.loads(raw)
    byid = {p["ProcessId"]: p for p in procs}
    user, host = getpass.getuser(), socket.gethostname()
    scrub = lambda s: re.sub(re.escape(host), "WORKSTATION", re.sub(re.escape(user), "user", s or "", flags=re.I), flags=re.I)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    n = 0
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for p in procs:
            if not p.get("CommandLine") or not p.get("ExecutablePath"):
                continue                                # protected / kernel processes
            par = byid.get(p["ParentProcessId"]) or {}
            ed = {"image": scrub(p["ExecutablePath"]), "commandLine": scrub(p["CommandLine"]),
                  "parentImage": scrub(par.get("ExecutablePath") or ""), "parentCommandLine": scrub(par.get("CommandLine") or ""),
                  "user": "WORKSTATION\\user"}
            sysd = {"providerName": "Microsoft-Windows-Sysmon", "eventID": "1", "channel": SYSMON,
                    "computer": "WORKSTATION", "level": "4", "keywords": "0x8000000000000000"}
            f.write(json.dumps(win_event(sysd, ed), ensure_ascii=False) + "\n")
            n += 1
    print(f"{n} process events → {out}  (user and host names scrubbed; folder is git-ignored — do not commit it)")


# =============================================================== report
def pct(x):
    return f"{100 * x:.0f}%"


def report(res, models_used, baseline_n, dropped, kinds):
    L = ["# Embedding experiments — results", "",
         "Generated by `python embed_lab.py all`. Models run locally: "
         + ", ".join(f"`{MODELS.get(k, k)}`" if k in MODELS else f"`{k}`" for k in models_used) + ".",
         f"Benign process baseline: {baseline_n} events from one Windows 11 workstation (snapshot of running processes, "
         "not committed — numbers that use it will differ on your machine).",
         f"Attack events: {kinds['tp']} events on which their tp file's own rule fires ({dropped} context events in tp files "
         f"dropped, not labelled as attacks). Benign test events: {kinds['tn']}.", ""]
    if "retrieval" in res:
        r = res["retrieval"]
        L += ["## 1. Threat-intel search — event → ATT&CK technique", "",
              f"Knowledge base: all {r['kb']} techniques of ATT&CK v{r['version']} (name + description). Query: the event as text. "
              f"Random guessing: hit@1 = {100 / r['kb']:.2f}%.", "",
              "| Model | Events | hit@1 | hit@5 | MRR | hit@5 (parent technique) |", "|---|---|---|---|---|---|"]
        for name, g in r["rows"]:
            for grp in ("all", "public", "synthetic"):
                if grp in g:
                    n, h1, h5, mrr, p5 = g[grp]
                    L.append(f"| {name} — {grp} | {n} | {pct(h1)} | {pct(h5)} | {mrr:.2f} | {pct(p5)} |")
        L.append("")
    if "cluster" in res:
        r = res["cluster"]
        L += ["## 2. Alert grouping — does a group ever mix techniques?", "",
              f"{r['n']} attack events from {r['techniques']} techniques (T1036.003 left out: each of its events is also "
              "another technique, so grouping it with that technique is not an error). Average-linkage clustering on cosine distance. "
              "A *mixed* group is the dangerous error: the analyst closes one incident and silently closes another technique with it.", "",
              "| Model | threshold | groups | ARI | mixed groups | example mix |", "|---|---|---|---|---|---|"]
        for name, sweep in r["rows"]:
            for th, ng, ari, nm, ex in sweep:
                L.append(f"| {name} | {th} | {ng} | {ari:.2f} | {nm} | {'; '.join('+'.join(x) for x in ex[:1])} |")
        L.append("")
    if "anomaly" in res:
        r = res["anomaly"]
        L += ["## 3. Anomaly detection — process creation vs a normal workstation", ""]
        if "skipped" in r:
            L += [f"Skipped: {r['skipped']}", ""]
        else:
            L += [f"{r['attack']} attack process events vs {r['benign']} distinct benign ones. Score: mean cosine distance to the "
                  "5 nearest benign processes (leave-one-out for benign).",
                  f"The 18 Sigma rules raise {r['rule_fp']} alerts on this benign set. (Their detection rate is 100% here by "
                  "construction — attack events are defined as the events the rules fire on — so it is not a comparison.)", "",
                  "| Model | ROC AUC | detected @ 1% FP | detected @ 5% FP | attacks scored most normal |",
                  "|---|---|---|---|---|"]
            for name, auc, d1, d5, missed in r["rows"]:      # nothing from the local baseline is written to RESULTS.md
                L.append(f"| {name} | {auc:.2f} | {pct(d1)} | {pct(d5)} | {', '.join(missed[:2])} |")
            L.append("")
    if "variants" in res:
        r = res["variants"]
        L += ["## 4. Variant detection — obfuscated command lines that still run", ""]
        if "skipped" in r:
            L += [f"Skipped: {r['skipped']}", ""]
        else:
            L += [f"{r['variants']} variants of {r['tp']} attack process events. Every transform keeps the command working:", ""]
            L += [f"- `{t}` — {why}" for t, why in TRANSFORMS.items()] + ["- `combo` — all applicable transforms except rename, stacked", ""]
            L += ["Embedding/TF-IDF detector: alert when the variant is closer to a known attack than 99% of benign processes are "
                  "to any attack, **and** the closest attack has the same technique. The source event, and every other event "
                  "carrying the same payload (Base64, URL, …), is removed from the known-attack library for that variant.",
                  "Two operating points: threshold set with the benign test look-alikes included (realistic — legitimate "
                  "`schtasks /create`, `vssadmin list` exist in production) and with ordinary processes only (optimistic).", ""]
            cols = list(TRANSFORMS) + ["combo"]
            L.append("| Detector | " + " | ".join(f"{c} (n={r['per_t'].get(c, 0)})" for c in cols) + " | all variants (detector rows: rules OR detector) |")
            L.append("|---|" + "---|" * (len(cols) + 1))
            L.append(f"| **{r['n_rules']} Sigma rules** (source rule, or T1036.003 for a renamed binary) | " + " | ".join(pct(r["rules"][c]) if c in r["rules"] else "–" for c in cols)
                     + f" | {pct(r['rule_either_base'])} |")
            for name, thr, per, either in r["rows"]:
                L.append(f"| {name} (sim > {thr:.2f}) | " + " | ".join(pct(per[c]) if c in per else "–" for c in cols)
                         + f" | {pct(either)} |")
            L += ["", "Variants the rules miss (first few):", ""]
            L += [f"- `{s}` / {t}: `{c}`" for s, t, c in r["examples"]] + [""]
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["collect-baseline", "retrieval", "cluster", "anomaly", "variants", "all"])
    ap.add_argument("--model", action="append", help="bge | minilm | code | tfidf-char | tfidf-word (repeatable)")
    ap.add_argument("--baseline", default=BASELINE)
    ap.add_argument("--no-write", action="store_true", help="print, do not rewrite RESULTS.md")
    a = ap.parse_args()
    if a.cmd == "collect-baseline":
        return collect_baseline(a.baseline)
    all_rules = load_rules()
    (data, dropped), baseline = load_tests(all_rules), load_baseline(a.baseline)
    rules = [r for r in all_rules if not r.correlation]
    res = {}
    emb = a.model or ["bge", "bge-base", "minilm"]
    neural = [m for m in emb if not m.startswith("tfidf")]
    if a.cmd in ("retrieval", "all"):
        res["retrieval"] = exp_retrieval(neural + ["tfidf-word"], data)
    if a.cmd in ("cluster", "all"):
        res["cluster"] = exp_cluster(neural + ["tfidf-char"], data)
    if a.cmd in ("anomaly", "all"):
        res["anomaly"] = exp_anomaly(neural + ["tfidf-char"], data, baseline, rules)
    if a.cmd in ("variants", "all"):
        res["variants"] = exp_variants(neural + ["tfidf-char"], data, baseline, rules)
    text = report(res, neural + ["tfidf"], len(baseline), dropped,
                  Counter(d["kind"] for d in data))
    print(text)
    if a.cmd == "all" and not a.no_write:
        with open(os.path.join(HERE, "RESULTS.md"), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


if __name__ == "__main__":
    main()
