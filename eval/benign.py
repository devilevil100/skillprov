"""Benign-corpus measurement of skillprov.

(a) absolute signal hit rates over every file of every skill folder at HEAD;
(b) the delta: escalation(new, old, strict=True) for every first-parent commit
    that changed a skill folder, i.e. every upstream update as it landed on main.

Reads bare clones under data/*.git with `git cat-file`; nothing is checked out
or executed. GIT_NO_LAZY_FETCH keeps blobs >= 1 MiB (not cloned) missing, which
matches skillprov's TEXT_MAX: such files are not analysed as text.

Usage: python3 -I benign.py [repo.git ...]  -> out/benign.json, stdout summary
"""
import collections, importlib.util, json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("skillprov", HERE.parent / "skillprov.py")
sys.dont_write_bytecode = True     # no __pycache__ in the takehome dir
sp = importlib.util.module_from_spec(spec); sys.modules["skillprov"] = sp; spec.loader.exec_module(sp)
ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}


class Git:
    def __init__(self, d):
        self.d = str(d)
        self.cat = subprocess.Popen(["git", "-C", self.d, "cat-file", "--batch"], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, env=ENV)
        self.memo = {}

    def run(self, *a):
        return subprocess.run(["git", "-C", self.d, *a], capture_output=True, env=ENV).stdout.decode("utf-8", "surrogateescape")

    def obj(self, spec):
        """(type, bytes) or (None, None) when missing."""
        if spec in self.memo:
            return self.memo[spec]
        self.cat.stdin.write(spec.encode("utf-8", "surrogateescape") + b"\n"); self.cat.stdin.flush()
        head = self.cat.stdout.readline().split()
        if len(head) != 3 or not head[2].isdigit():     # "<spec> missing" (spec may hold spaces)
            r = (None, None)
        else:
            data = self.cat.stdout.read(int(head[2])); self.cat.stdout.read(1)
            r = (head[1].decode(), data)
        if r[0] == "blob" or r[0] is None:
            self.memo[spec] = r
        return r

    def tree_id(self, commit, path):
        t, _ = self.obj(f"{commit}:{path}" if path else f"{commit}^{{tree}}")
        if t != "tree":
            return None
        return self.run("rev-parse", f"{commit}:{path}" if path else f"{commit}^{{tree}}").strip()

    def version(self, tree):
        """skillprov.Version of a git tree: files as git stores them (links as links)."""
        files, folded = {}, {}
        for line in self.run("ls-tree", "-r", "-z", tree).split("\0"):
            if not line:
                continue
            meta, rel = line.split("\t", 1)
            mode, typ, sha = meta.split()
            parts = rel.split("/")
            if typ != "blob" or sp.DROP & set(parts):   # gitlinks and installer droppings
                continue
            cache = next((i for i, x in enumerate(parts[:-1]) if x in sp.CACHE_DIRS), None)
            if cache is not None:       # as walk_package: a cache folder is one digest, never read
                folded.setdefault("/".join(parts[:cache + 1]), []).append(sha + rel)
                continue
            files[rel] = (sha, mode)
        for k, v in folded.items():
            files[k] = (sp.blob_sha("\n".join(sorted(v)).encode()), "40000")
        read = lambda rel, blob: self.obj(blob)[1]
        md = sp._text(read("SKILL.md", files["SKILL.md"][0])) if "SKILL.md" in files else None
        return sp.Version(files, read, sp.parse_frontmatter(md)[0] if md else {}, tree=tree)


def file_signals(rel, raw):
    """What escalation() runs per file, whichever skillprov version is loaded."""
    if hasattr(sp, "_signals"):         # 0.4.0+: binary printable runs; exec/ only in SKILL.md
        return sp._signals(rel, raw)
    return sp.signals(sp._text(raw) or "")


def tool_id():
    import hashlib
    p = Path(spec.origin)
    return {"version": sp.VERSION, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "path": str(p)}


def skill_dirs_at(g, commit):
    paths = g.run("ls-tree", "-r", "--name-only", "-z", commit).split("\0")
    return sorted({p[:-len("SKILL.md")].rstrip("/") for p in paths if p == "SKILL.md" or p.endswith("/SKILL.md")})


def absolute(g, repo, acc):
    head = g.run("rev-parse", "HEAD").strip()
    dirs = skill_dirs_at(g, head)
    seen_files = set()
    for d in dirs:
        v = g.version(g.tree_id(head, d))
        acc["skills"] += 1
        skill_labels = set()
        tools = sp._tools(v.meta)
        if tools:
            skill_labels.add("frontmatter/allowed-tools-present")
            if any(t.split("(")[0].lower() not in sp.LOW_RISK for t in tools):
                skill_labels.add("frontmatter/allowed-tools-risky")
        if "hooks" in v.meta:
            skill_labels.add("frontmatter/hooks-present")
        for rel, (blob, mode) in v.files.items():
            path = f"{d}/{rel}" if d else rel
            raw = g.obj(blob)[1]
            text = sp._text(raw)
            if Path(rel).suffix.lower() in sp.EXEC_EXT or (raw and raw[:8].startswith(sp.EXEC_MAGIC) and text is None):
                skill_labels.add("binary/executable-present")
            if raw is None or (text is None and not hasattr(sp, "_signals")):
                continue
            first = path not in seen_files
            seen_files.add(path)
            if first:
                acc["text_files"] += 1
                acc["blobs"].add(blob)
            for label, hits in file_signals(rel, raw).items():
                skill_labels.add(label)
                if first:
                    acc["file_hits"][label] += 1
                    acc["examples"].setdefault(label, [])
                    if len(acc["examples"][label]) < 6:
                        ev, ln = next(iter(hits.values()))
                        acc["examples"][label].append(f"{repo}:{path}:{ln}: {sp.clean(ev)[:100]}")
        for lab in skill_labels:
            acc["skill_hits"][lab] += 1
        if skill_labels - {"frontmatter/allowed-tools-present"}:
            acc["skills_any"] += 1
    acc["per_repo"][repo] = len(dirs)


def deltas(g, repo, out):
    log = g.run("log", "--first-parent", "--diff-merges=first-parent", "--no-renames", "-z",
                "--format=%x01%H %P", "--name-only", "HEAD")
    commits = []                                    # newest first
    for chunk in log.split("\x01")[1:]:
        parts = [p.strip("\n") for p in chunk.split("\0")]
        ids = parts[0].split("\n")[0].split()
        names = [p for p in (parts[0].split("\n", 1)[1:] + parts[1:]) if p]
        commits.append((ids[0], ids[1] if len(ids) > 1 else None, names))
    cand = {n[:-len("SKILL.md")].rstrip("/") for _, _, ns in commits for n in ns
            if n == "SKILL.md" or n.endswith("/SKILL.md")}
    by_base = collections.defaultdict(list)
    for d in cand:
        by_base[d.rsplit("/", 1)[-1]].append(d)
    stats, ucommits = collections.Counter(), set()
    for c, parent, names in reversed(commits):
        touched = {d for d in cand for n in names if d == "" or n.startswith(d + "/")}
        for d in sorted(touched):
            new_t = g.tree_id(c, d)
            if not new_t or g.obj(f"{c}:{d}/SKILL.md" if d else f"{c}:SKILL.md")[0] != "blob":
                stats["deleted_or_not_skill"] += 1
                continue
            old_t, how = None, "update"
            if parent and g.obj(f"{parent}:{d}/SKILL.md" if d else f"{parent}:SKILL.md")[0] == "blob":
                old_t = g.tree_id(parent, d)
            elif parent:                             # created here; a move keeps its baseline
                for o in by_base[d.rsplit("/", 1)[-1]]:
                    if o != d and g.obj(f"{parent}:{o}/SKILL.md")[0] == "blob" and g.obj(f"{c}:{o}/SKILL.md")[0] != "blob":
                        old_t, how = g.tree_id(parent, o), "move"
                        break
            if old_t is None:
                stats["created"] += 1
                continue
            if old_t == new_t:              # a pure rename: same tree, nothing to compare
                stats[how + "_identical"] += 1
                continue
            stats[how] += 1
            stats["root_" + how] += d == ""
            ucommits.add(c)
            nv = g.version(new_t)
            f = sp.escalation(nv, g.version(old_t), strict=True)
            # what a non-delta scanner sees on the same update: every signal in the new version
            a = {x["signal"] for x in sp.escalation(nv, None)}
            stats["abs_any"] += bool(a)
            stats["abs_text"] += bool(a - {"allowed-tools/pre-approval-widened", "frontmatter/hooks-added"})
            if f:
                out.append({"repo": repo, "skill": d or "(root)", "commit": c, "how": how,
                            "gates": any(x["severity"] == "HIGH" for x in f),
                            "findings": [{k: (sp.clean(x[k]) if k == "evidence" else x[k])
                                          for k in ("signal", "file", "line", "severity", "evidence")} for x in f]})
    stats["commits_with_update"] = len(ucommits)
    return stats


def main():
    repos = [Path(p) for p in sys.argv[1:]] or sorted((HERE / "data").glob("*.git"))
    acc = {"skills": 0, "skills_any": 0, "text_files": 0, "blobs": set(), "per_repo": {},
           "file_hits": collections.Counter(), "skill_hits": collections.Counter(), "examples": {}}
    gated, upd = [], {}
    for r in repos:
        g = Git(r)
        name = r.name[:-4]
        absolute(g, name, acc)
        upd[name] = dict(deltas(g, name, gated))
        print(f"{name}: skills={acc['per_repo'][name]} {upd[name]} findings={sum(1 for x in gated if x['repo'] == name)}",
              file=sys.stderr)
    acc["blobs"] = len(acc["blobs"])
    n_upd = sum(s.get("update", 0) + s.get("move", 0) for s in upd.values())
    res = {"skillprov": tool_id(), "absolute": acc, "updates": upd, "n_updates": n_upd,
           "n_with_findings": len(gated), "n_gating": sum(x["gates"] for x in gated),
           "n_commits_with_update": sum(s.get("commits_with_update", 0) for s in upd.values()),
           "n_updates_abs_any": sum(s.get("abs_any", 0) for s in upd.values()),
           "n_updates_abs_text": sum(s.get("abs_text", 0) for s in upd.values()),
           "n_gating_commits": len({(x["repo"], x["commit"]) for x in gated if x["gates"]}),
           "gate_labels": collections.Counter(f["signal"] for x in gated for f in x["findings"]
                                              if f["severity"] == "HIGH"),
           "findings": gated}
    (HERE / "out").mkdir(exist_ok=True)
    (HERE / "out/benign.json").write_text(json.dumps(res, indent=1, default=list))
    print(json.dumps({k: v for k, v in res.items() if k not in ("findings", "absolute", "updates")}, indent=1))
    print("skills", acc["skills"], "text files", acc["text_files"], "unique blobs", acc["blobs"],
          "skills with any non-allowed-tools signal", acc["skills_any"])
    for lab, n in sorted(acc["skill_hits"].items(), key=lambda x: -x[1]):
        print(f"{lab:45} skills {n:5} ({100*n/acc['skills']:.1f}%)  files {acc['file_hits'].get(lab, 0)}")


if __name__ == "__main__":
    main()
