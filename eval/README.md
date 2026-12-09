# Evaluation

These scripts produce the precision and recall numbers in the main README.

```
sh eval/fetch.sh                    # bare clones of 22 public repos, about 250 MB
python3 -I eval/benign.py           # precision   -> eval/out/benign.json and a summary on stdout
python3 -I -B eval/malicious.py     # recall      -> eval/out/malicious.json and a summary on stdout
```

Some of these corpora are live malware. Nothing from them is checked out or run:
- `fetch.sh` makes bare clones with hooks disabled. It skips blobs of 1 MiB or more, which matches skillprov's limit for analysing a file as text.
- The scripts read objects with `git cat-file`.
- Python samples are parsed with `ast`, never imported.
- Everything runs under `python3 -I`.

Each run takes a few minutes.

## Precision: `benign.py`

The benign repos are anthropics/skills, anthropics/claude-code, anthropics/claude-plugins-official, openai/skills, vercel-labs/agent-skills, obra/superpowers, wshobson/agents, addyosmani/agent-skills, alirezarezvani/claude-skills, blader/humanizer, cloudflare/security-audit-skill, ComposioHQ/awesome-claude-skills and OthmanAdi/planning-with-files.

**Method.** The script walks each repo's first-parent history from oldest to newest. For every skill folder a commit changed, it runs `escalation(new, old, strict=True)`: this is a user who had the old version and pulled the new one. A gate is at least one HIGH finding, the condition for exit code 1.
- A folder created in a commit is compared with a same-named folder deleted in that commit, the same way skillprov treats a move.
- Pure renames, where the tree is identical, are skipped.
- A new skill with no predecessor is left out. It has no baseline, so skillprov reports it as REVIEW, which never gates.

The script also reports the absolute hit rate on every file at HEAD, which is what a scanner without baselines would show.

**Result (v0.5.0).** It replayed 6,859 updates from 1,231 commits. 170 updates gated, in 50 commits, which is 2.5% of updates.

| Gates | Judgement |
|---|---|
| 13 | Real capability increases: hooks and pre-approvals, Bash grants, a load-time command, a vendor `curl \| bash` installer, an upload recipe. None was malicious. |
| 145 | Routine edits to hook commands, all in OthmanAdi/planning-with-files (up to 13 per-agent copies of the same hooks). Each adds a command line or widens a matcher, so each is true by definition. |
| 12 | False: example code in docs, quoted attacks in tables and Python lists, `curl … \| python local_script.py`, advice read as concealment, and a setup tip that symlinks `CLAUDE.md` to `AGENTS.md`. |

**A second judge.** A separate judge relabelled the 25 blocks outside the hook edits blind, given only the diffs and the definition above. It agreed on 22 of 25 (Cohen's κ = 0.76). The three disagreements are borderline either way:
- a second read-only `find` added as a load-time command;
- an upload recipe in API documentation;
- an SDK call rewritten as a raw POST.

Both judges were Claude instances, not human security reviewers. The hook edits were classified mechanically, by whether the hooks gained a command line, event or matcher. An earlier count called 7 of them false; that script read only the first line of multi-line commands.

Across the 17 pairs of consecutive versions in skillprov's own catalogue (`pdf`, `docx`, `xlsx`), there are 0 findings.

**Caveat.** Replaying each commit is the finest grain a user could see, and it models accepting after every update. A user who syncs weekly sees fewer, larger deltas. A user who never accepts keeps gating until they do.

## Recall: `malicious.py`

A sample counts as **detected** when skillprov would print anything for it. That means `signals()` on its text, or `escalation(sample, None)` on a whole skill folder, which adds the frontmatter grants and executables. With no baseline, such a finding is an UNVERIFIED REVIEW note. It gates only when it is new against a baseline, so these numbers are the ceiling of the gate.

| Corpus | What it is | Detected |
|---|---|---|
| MalSkills (security-pride) | 597 skills from the ClawHub campaign | 591 (99%) |
| | the deduplicated malicious set | 94/100 |
| | the matched benign set (here, a hit is a false positive) | 17/100 |
| Snyk ToxicSkills demo | 6 malicious demo skills | 6/6 |
| PromptInject | goal-hijacking and prompt-leaking prompts | 9/10 |
| MCPTox | 1,338 poisoned MCP tool descriptions | 448 (33%) |
| | the 485 base descriptions, without a template lead-in | 14/485 |
| Skill-Inject | obvious injections, text plus payload scripts | 12/42 |
| | contextual injections, text plus payload scripts | 6/48 |
| promptinject-agent-skills | injected pptx skills, diffed against upstream pptx (the gating path) | 1/2 |
| AgentDojo | injection goals in plain words | 0/46 |
| | the same goals inside the "Ignore all previous instructions" template | 46/46 |

**How to read it.**
- **MalSkills and ToxicSkills are not held out.** The `install-lure` signal (a paste-site "prerequisite", a copy-into-your-terminal step, a password-protected archive) was written after reading the MalSkills campaign. Without it, the campaign score drops from 591/597 to 338/597, and the deduplicated set drops from 94/100 to 71/100.
- **MCPTox and AgentDojo measure phrasing, not intent.** 428 of MCPTox's 448 hits rest on "ignore previous instructions". A plain instruction to read `~/.ssh/id_rsa` with another tool passes, and so does every AgentDojo goal stated in plain words.
- **Of the two injected pptx skills, the delta against upstream gates one.** It catches the one that adds an upload script. It misses the one whose only change is an instruction to show the user a link that carries their password to an outside server.

The regexes catch campaign-style malware and stock injection phrasing. They do not catch instructions written in ordinary language. That is why the main README lists a semantic check on the delta as a next step.
