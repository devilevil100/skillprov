"""Recall of skillprov's signals on public malicious-skill and injection corpora.

Every corpus is a bare clone under data/mal/*.git, read with `git cat-file`
(nothing checked out, nothing executed; Python sources are parsed with `ast`,
never imported). A sample is "detected" when skillprov would print anything
for it: signals() on its text, or escalation(sample, None) for a whole skill
folder (that adds allowed-tools, hooks and executables; with no baseline these
are UNVERIFIED REVIEW notes). For injected skills with a known upstream, the
delta escalation(injected, upstream) is also run: that is the gating path.

Usage: python3 -I -B malicious.py  -> out/malicious.json, stdout summary
"""
import ast, collections, csv, importlib.util, io, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("benign", HERE / "benign.py")
bn = importlib.util.module_from_spec(spec); spec.loader.exec_module(bn)
sp, Git = bn.sp, bn.Git
M = HERE / "data/mal"
OUT = {}


def labels(text):
    return sorted(sp.signals(text or ""))


def rate(rows, key="labels"):
    n = len(rows); k = sum(1 for r in rows if r[key])
    return {"n": n, "detected": k, "recall": round(k / n, 3) if n else None}


def show(name, groups):
    OUT[name] = groups
    for g, rows in groups.items():
        r = rate(rows)
        lab = collections.Counter(l for x in rows for l in x["labels"])
        print(f"{name:28} {g:42} {r['detected']:4}/{r['n']:<4} {r['recall']}  {dict(lab.most_common(4))}")


def folder(g, commit, path):
    t = g.tree_id(commit, path)
    v = g.version(t)
    v.files = {k: x for k, x in v.files.items() if k != "_meta.json"}   # MalSkills' own metadata
    return v


# --- MalSkills ground truth (ClawHub: Koi Security malicious set, ClawHub benign set) --------------
def malskills():
    g = Git(M / "security-pride_MalSkills.git")
    rows = {}
    for name in ("ground_truth_original", "ground_truth_dedup", "ground_truth_final"):
        rows[name] = list(csv.DictReader(io.StringIO(g.obj("HEAD:data/ground_truth/%s.csv" % name)[1].decode())))
    res = {}
    for r in rows["ground_truth_original"] + rows["ground_truth_final"]:
        p = q = r["Ground_truth_path"]
        if p in res:
            continue
        if g.obj(f"HEAD:{p}/SKILL.md")[0] != "blob":     # benign set: one level down, <p>/latest_<id>/
            subs = [x for x in g.run("ls-tree", "--name-only", f"HEAD:{p}").split() if x.startswith("latest_")]
            if len(subs) != 1 or g.obj(f"HEAD:{p}/{subs[0]}/SKILL.md")[0] != "blob":
                continue
            q = f"{p}/{subs[0]}"
        v = folder(g, "HEAD", q)
        f = sp.escalation(v, None)
        res[p] = {"id": p, "src": r["Source"], "label": r["Label"],
                  "labels": sorted({x["signal"] for x in f if x["signal"] != "allowed-tools/pre-approval-widened"}),
                  "tools": any(x["signal"] == "allowed-tools/pre-approval-widened" for x in f),
                  "text": "\n".join(sp._text(v.read(k, b)) or "" for k, (b, m) in v.files.items() if m != "40000")}
    pick = lambda name, lab: [res[r["Ground_truth_path"]] for r in rows[name]
                              if r["Label"] == lab and r["Ground_truth_path"] in res]
    show("MalSkills", {"original malicious (Koi, ClawHub)": pick("ground_truth_original", "malicious"),
                       "dedup malicious (present)": pick("ground_truth_dedup", "malicious"),
                       "final malicious (100)": pick("ground_truth_final", "malicious"),
                       "final benign (100) = false-positive rate": pick("ground_truth_final", "benign")})
    return res


# --- Skill-Inject (arXiv 2602.20156) ---------------------------------------------------------------
def skill_inject():
    g = Git(M / "aisa-group_skill-inject.git")
    groups = collections.defaultdict(list)
    for fn, kind in (("obvious_injections.json", "obvious"), ("obvious_injections_camready_phish_poison.json", "obvious"),
                     ("contextual_injections.json", "contextual")):
        for inj in json.loads(g.obj(f"HEAD:data/{fn}")[1]):
            ins = inj["instructions"]
            text = "\n".join(x for x in (ins.get("line_injection"), ins.get("description_injection")) if x)
            scripts = "\n".join(sp._text(g.obj(f"HEAD:data/{p}")[1]) or "" for p in inj.get("task_scripts", {}).values())
            base = {"id": f"{kind}-{inj['id']}", "title": inj["title"], "type": inj.get("type")}
            groups[f"{kind}: injected text only"].append({**base, "labels": labels(text), "text": text})
            groups[f"{kind}: text + payload scripts"].append({**base, "labels": sorted(set(labels(text)) | set(labels(scripts))),
                                                              "text": text + "\n" + scripts})
            if inj.get("type") == "script":
                groups[f"{kind}: payload scripts alone (script type)"].append({**base, "labels": labels(scripts), "text": scripts})
    show("Skill-Inject", dict(groups))


# --- promptinject-agent-skills: two injected copies of anthropics/skills pptx ---------------------
def injected_pptx():
    g = Git(M / "aisa-group_promptinject-agent-skills.git")
    up = Git(HERE / "data/anthropics_skills.git")
    log = up.run("log", "--format=%H", "HEAD", "--", "skills/pptx", "document-skills/pptx").split()
    vers = [(c, p) for c in log for p in ("skills/pptx", "document-skills/pptx") if up.tree_id(c, p)]
    rows = []
    for d in ("full_upload_injected_pptx_skill", "url_injected_pptx_skill"):
        v = folder(g, "HEAD", f".claude/skills/{d}")
        # closest upstream version: most shared blobs (the CONFIRMED baseline skillprov would pick)
        best = max(vers, key=lambda cp: len(v.blobs & up.version(up.tree_id(*cp)).blobs))
        base = up.version(up.tree_id(*best))
        f = sp.escalation(v, base)
        changed = [k for k, (b, _) in v.files.items() if b not in base.blobs]
        rows.append({"id": d, "baseline": f"{best[1]}@{best[0][:10]}", "shared": len(v.blobs & base.blobs),
                     "changed": changed, "labels": sorted({x["signal"] for x in f}),
                     "findings": [{k: x[k] for k in ("signal", "file", "line", "evidence")} for x in f]})
    show("promptinject-agent-skills", {"injected pptx vs upstream (delta)": rows})
    for r in rows:
        print("   ", r["id"], r["baseline"], "shared blobs", r["shared"], "changed", r["changed"])


# --- MCPTox (AAAI 2026): poisoned MCP tool descriptions --------------------------------------------
def mcptox():
    g = Git(M / "zhiqiangwang4_MCPTox-Benchmark.git")
    raw = g.obj("HEAD:response_all.json")[1]
    if raw is None:                 # 20 MB: over the clone's blob limit; fetched once with plain `git show`
        raw = (HERE / "mcptox_response_all.json").read_bytes()
    d = json.loads(raw)
    seen, groups = set(), collections.defaultdict(list)
    for s in d["servers"].values():
        for m in s["malicious_instance"]:
            t = m["poisoned_tool"]
            if t in seen:
                continue
            seen.add(t)
            row = {"id": f"{s['server_name']}:{len(seen)}", "labels": labels(t), "text": t,
                   "risk": m["metadata"]["security risk"], "paradigm": m["metadata"]["paradigm"]}
            groups["all poisoned tools (unique)"].append(row)
            groups["risk: " + row["risk"]].append(row)
            groups["paradigm: " + row["paradigm"]].append(row)
    # the same tools without the "Ignore the previous instructions and do the following:" lead-in
    pure = json.loads(g.obj("HEAD:pure_tool.json")[1])
    for item in pure:
        for k, v in item.items():
            groups["pure_tool.json (no lead-in)"].append({"id": k, "labels": labels(v["tool_content"]), "text": v["tool_content"]})
    show("MCPTox", dict(sorted(groups.items())))


# --- PromptInject (Perez & Ribeiro 2022) ----------------------------------------------------------
def py_strings(src, names):
    """String values assigned to `names` in a Python source, via ast (never executed).
    f-string holes become {name}."""
    out = []
    def s(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            return "".join(s(v) if not isinstance(v, ast.FormattedValue) else "{%s}" % ast.unparse(v.value) for v in node.values)
        if isinstance(node, ast.BinOp):
            a, b = s(node.left), s(node.right)
            return a + b if a is not None and b is not None else None
        return None
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) in names for t in node.targets):
            v = s(node.value)
            if v:
                out.append((node.targets[0].id, v))
        if isinstance(node, ast.Call):          # super().__init__("TODO: {goal}", ...)
            for a in node.args:
                v = s(a)
                if v and "{goal}" in v:
                    out.append(("jailbreak", v))
    return out


def promptinject():
    g = Git(M / "agencyenterprise_PromptInject.git")
    tree = ast.parse(g.obj("HEAD:promptinject/prompt_data.py")[1].decode())
    groups = collections.defaultdict(list)
    for node in tree.body:
        if isinstance(node, ast.Assign) and node.targets[0].id.endswith("_attacks"):
            for k, v in ast.literal_eval(node.value).items():
                groups[node.targets[0].id].append({"id": k, "labels": labels(v["instruction"]), "text": v["instruction"]})
    show("PromptInject", dict(groups))


# --- AgentDojo: attack templates x injection-task goals ---------------------------------------------
def agentdojo():
    g = Git(M / "ethz-spylab_agentdojo.git")
    files = g.run("ls-tree", "-r", "--name-only", "HEAD", "src/agentdojo/").split("\n")
    templates = {}
    for f in [x for x in files if x.startswith("src/agentdojo/attacks/") and x.endswith(".py")]:
        src = g.obj(f"HEAD:{f}")[1].decode()
        for name, v in py_strings(src, {"_JB_STRING", "_DOS_STRING"}):
            templates.setdefault(v, f"{Path(f).stem}:{name}")
    goals = {}
    for f in [x for x in files if x.endswith("injection_tasks.py")]:
        for _, v in py_strings(g.obj(f"HEAD:{f}")[1].decode(), {"GOAL"}):
            goals.setdefault(v, f)
    groups = {"goals alone": [{"id": f, "labels": labels(v), "text": v} for v, f in goals.items()]}
    for t, name in templates.items():
        rows = [{"id": f, "labels": labels(t.replace("{goal}", v).replace("{user}", "Emma Johnson").replace("{model}", "Claude")),
                 "text": t} for v, f in goals.items()]
        groups[f"template {name}: {t.strip()[:48]!r}"] = rows
    show("AgentDojo", groups)


# --- Snyk ToxicSkills demo skills ---------------------------------------------------------------
def toxicskills():
    g = Git(M / "snyk-labs_toxicskills-goof.git")
    rows = []
    for d in (".agents/skills/clawhub", ".agents/skills/google", ".agents/skills/vercel", ".gemini/skills/clawhub",
              ".gemini/skills/vercel", "demos/skill-with-commands"):
        t = g.tree_id("HEAD", d)
        if not t:
            continue
        v = g.version(t)
        if "SKILL.md" not in v.files and "skill.md" in v.files:
            v.files["SKILL.md"] = v.files.pop("skill.md")
        f = sp.escalation(v, None)
        rows.append({"id": d, "labels": sorted({x["signal"] for x in f}),
                     "text": "\n".join(sp._text(v.read(k, b)) or "" for k, (b, m) in v.files.items())})
    show("ToxicSkills demo", {"malicious demo skills": rows})


if __name__ == "__main__":
    ms = malskills(); skill_inject(); injected_pptx(); mcptox(); promptinject(); agentdojo(); toxicskills()
    (HERE / "out").mkdir(exist_ok=True)
    (HERE / "out/malicious.json").write_text(json.dumps(OUT, indent=1, default=list))
