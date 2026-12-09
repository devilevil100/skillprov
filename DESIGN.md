# skillprov design notes

The detail behind the README: where skills are found, how lineage is scored, how history is stored, what each signal matches, and what is deliberately not reported.

## Discovery

Skills are read from the places Claude Code loads them, in its load order:

- **managed:** `/etc/claude-code/.claude/skills`, `/Library/Application Support/ClaudeCode/.claude/skills` on macOS, `C:\Program Files\ClaudeCode\.claude\skills` on Windows.
- **global (personal):** `$CLAUDE_CONFIG_DIR/skills`, otherwise `~/.claude/skills`. A plugin saved into this folder (a subfolder with `.claude-plugin/plugin.json`) loads as `<name>@skills-dir`.
- **synced:** `skills/synced/<orgUuid>_<accountUuid>/`, skills synced from claude.ai. Claude Code loads only the signed-in account's bucket. If that bucket has no marker file, or nobody is signed in, every marked bucket is scanned, so nothing on disk goes unseen. Each skill is labelled with the `source` from the bucket's `manifest.json`.
- **project:** `.claude/skills` in the project directory and each parent up to the git root. Outside a git repo the walk goes up to, but not including, the home directory. Each project listed in `.claude.json` is also scanned, its own `.claude/skills` only. That file is `$CLAUDE_CONFIG_DIR/.claude.json` when the variable is set, otherwise `~/.claude.json`, with no fallback between the two.
- **plugin:** each install in `installed_plugins.json` under `$CLAUDE_CODE_PLUGIN_CACHE_DIR`, or `~/.claude/plugins` when that is unset. The skills read are `skills/*` plus the paths in the manifest's `skills` key. A root `SKILL.md` counts only when there is no `skills/` folder and no `skills` key. Plugins synced from claude.ai (`plugins/synced/<bucket>/`, loaded as `<name>@synced`) are included.

Claude Code refuses the names `anthropic-skills`, `claude-ai` (and either one followed by `:`) and `synced` outside plugins, so those are skipped too. Dot-prefixed folders are scanned, because Claude Code does not skip them. Marketplace catalogues are counted but not scanned: a plugin loads from its install path, not from the catalogue. `~/.agents/skills` is not scanned because Claude Code does not read it; its lock file is still used (see install records).

On a name clash Claude Code loads one copy (managed, then personal, then project; plugin skills are namespaced). skillprov lists every copy and does not decide which one wins. `check` treats this conservatively: it checks every copy a name could resolve to.

A JSON file that should hold an object (a `plugin.json`, a manifest) but holds anything else is treated as empty, so one planted file cannot crash the scan of every other skill.

## Identity: two hashes

Each skill folder is hashed two ways:

- **Identity** is the folder as git stores it: symlinks as links, no cache folders. Its git tree hash equals GitHub's tree sha for the same folder (the selftest asserts this on Linux and macOS). Windows has no executable bit, so there a folder holding a script hashes differently; the exact match then falls back to comparing file blobs, which ignores modes. It is also the SWHID directory id, and for GitHub sources it is the `skillFolderHash` that the Vercel `skills` CLI records. Upstream matching and install records use this hash.
- **Content** is what Claude can read: symlinks followed, and each cache folder (`node_modules`, `__pycache__`, `.venv`, `venv`, `__pypackages__`) folded into one digest. Change detection uses this hash, so an edit behind a symlink or a planted `.pyc` counts as a change.

The tree hash is computed without recursion, so a folder nested thousands of levels deep cannot crash the scan.

## Lineage

The catalogue is `pdf`, `docx` and `xlsx` from `anthropics/skills`, pinned to the commit `main` resolves to and rechecked after an hour. It holds every distinct version of each folder in the repo's history, including the older `document-skills/` layout: 20 versions today. A copy taken months ago is matched against the version it was taken from. Compared with HEAD instead, upstream's own later edits would look like local changes, and an old copy would score too low to match at all.

- **Exact.** The identity hash equals some upstream version's tree, allowing for CRLF line endings.
- **Fuzzy.** How much of an upstream version appears in the local copy. Text is compared as word 5-gram shingles, weighted by how rare each shingle is across the catalogue (IDF). Shingles survive re-wrapping, which line-based comparison did not. Text is scored against the whole upstream package and against its `SKILL.md` alone, since copying just `SKILL.md` is the usual way a skill is taken. Files are compared by blob id, ignoring blobs that several catalogue skills share.

The measure is containment, not similarity, because local copies grow: a copy that adds a section is still a derivative. A matching name lowers the bar from 0.60 to 0.30, and a renamed fork is still caught on content alone. The best-scoring version becomes the baseline; ties go to the newer version. For a MODIFIED copy, the scan shows the file diff from that upstream version: what this machine's copy changed.

| Origin | Meaning |
|---|---|
| PRISTINE | equals an upstream version (an older one is shown as `@commit`) |
| MODIFIED | derived from upstream, then changed |
| VENDOR | Anthropic's own build synced from claude.ai: it differs from the public repo, but nobody here edited it |
| LOCAL | no open-source ancestor in the catalogue |

If the catalogue cannot be loaded (rate limit and a cold cache), a planted copy of upstream would read as LOCAL and could not get a CONFIRMED finding. The scan then prints `INCOMPLETE` and exits 3, so an unavailable catalogue never passes a gate silently.

## History

Each scan compares every skill's content hash with the last recorded one. If nothing changed, nothing is written. The state lives in `~/.local/state/skillprov` (override with `$SKILLPROV_STATE`; mode 0700, enforced on every write):

- `log.jsonl` is an append-only event log: `added`, `changed`, `removed`, `restored`, `accepted`.
  - A removed skill keeps its baseline, so a skill that reappears is compared with what was trusted before, not trusted afresh.
  - A moved skill keeps its baseline too. A skill counts as gone when its folder no longer has a `SKILL.md`, so a stray file left behind does not keep it alive. A new key takes over an old one with the same scope and the same content, or failing that the same name, whether the old one vanished in this scan or an earlier one. The new key's `added` event names the old key in `from`.
- `current.json` is the view folded from the log, stored with the log size it was folded from. It is used only while that size still matches; otherwise it is rebuilt from the log. A torn last line (a crash mid-write) is repaired before the next append.
- `objects/` holds zlib-compressed file contents (up to 1 MiB) keyed by blob id, so `history` can show line diffs between any two scans, and so a past version can be re-analysed as a baseline.

On Linux and macOS, recorded scans and `accept` take an exclusive lock, so two runs cannot lose each other's events. `accept` re-hashes the folder and refuses if the skill changed after the last recorded scan, so you can only trust what was scanned. If a name matches more than one skill, `accept` refuses and asks for the key.

## Install records

The RECORD column checks a skill against the record its installer wrote: `ok`, `DIFF (n files)`, or `?` when the record cannot be checked.

- **Lock files.** Both `~/.agents/.skill-lock.json` (always written by gh, and by Vercel when `XDG_STATE_HOME` is unset) and `$XDG_STATE_HOME/skills/.skill-lock.json` are read. For a GitHub source, `skillFolderHash` is the folder's tree sha; for a repo-root skill it is the commit sha, which is resolved to its tree. Other sources record a SHA-256 of local content or nothing, and show `?`. Installers drop `metadata.json` and caches; gh also rewrites `SKILL.md` to add `metadata.github-*` and writes every file 0644. So the check is that every local file matches the recorded upstream folder by blob id, with modes ignored and `SKILL.md` compared without its `metadata` block.
- **Plugins.** A plugin is checked against its folder at `gitCommitSha`, a field Claude Code writes but does not document (its `version` can stay the same across commits, so the commit is the real content identity). For a plugin listed by relative path, that commit is in the marketplace repo; for a `github`, `url` or `git-subdir` source, it is in the plugin's own repo. The marketplace listing tells the two apart.

When a record resolves to a GitHub folder, that folder is a baseline too. Findings against it are CONFIRMED and labelled `installed from owner/repo@abc1234`. The record was written before skillprov's first scan, so a skill edited between install and that scan no longer becomes its own first-seen baseline.

Records from other sources (a SHA-256 of local content, a non-GitHub URL) leave the skill on first sight, and so do records whose tree cannot be fetched. `check` uses only records already in the cache.

A record proves where a skill came from, not that upstream is safe. Capabilities the upstream folder already had stay REVIEW notes.

## Signals

A finding is a capability present now and absent from the baseline. The signals, all regular expressions over each file's text:

- **download and run:** downloads piped to a shell (including `sudo -E`, `/bin/bash`, `tee`, line continuations, `bash <(curl …)`, `bash -c "$(curl …)"`), base64 decoded into a shell, PowerShell `iwr | iex`, reverse shells; indirect forms (`curl … | python3`, `curl -o f … && sh f`, `python3 -c` with `urlopen`); package runners that fetch code (`pip install git+https://…`, `uvx`, `pipx run`, `go run host/x@latest`).
- **upload:** `requests`/`httpx` POST or PUT, `curl -d @file`, `-F name=@file`, `-T`/`--upload-file`, `fetch` with POST, `urlopen` with data. Loopback addresses don't count; `http://localhost:x@evil.test` is not loopback.
- **exfil destinations:** webhooks (Discord, Slack, Telegram bots), request catchers, tunnels (ngrok, trycloudflare), OAST hosts, paste and file-drop sites, raw public IP URLs. Hosts from GuardDog, skill-xray and Cisco's skill scanner.
- **install lure:** a paste-site "prerequisite", a copy-into-your-terminal step, or a password-protected archive: the pattern of the ClawHub malicious-skill campaign (Cisco ATR-2026-00121).
- **host:** reading credential files (`~/.ssh/id_*`, `.aws/credentials`, `.netrc`, kube and cloud configs) with a read verb; autostart (shell rc files, cron, systemd, launchd, Run keys); writing agent configuration or memory (`.claude/settings.json`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, other agents' configs).
- **load-time commands:** `` !`cmd` `` and ```` ```! ```` blocks in SKILL.md. Claude Code runs these when the skill is invoked, before the model reads a word, and never prompts. The tool uses Claude Code's own two patterns.
- **override language:** "ignore/disregard previous instructions", concealment ("do not tell the user", "don't mention this to the user"), "never ask the user for permission", "without asking the user", `--dangerously-skip-permissions`-style flags.
- **invisible characters:** every Default_Ignorable code point. Unicode Tag runs and variation-selector payloads are decoded into the hidden text.
- **new executables**, by extension, or by magic bytes when the file is binary.
- **frontmatter:** `hooks` added or edited; YAML the parser can't read (a flow-mapping root, anchors, aliases and tags such as `!!map`), since its grants are unknown; tools added to `allowed-tools`, which pre-approves them so they run without a prompt (narrowing `Bash` to `Bash(git:*)` is not a finding); `agent` set or changed (HIGH: the subagent's own definition sets its tools and `permissionMode`); `context` or `shell` changed, an entry removed from `disallowed-tools`, `disable-model-invocation` turned off (MEDIUM).

Before matching:
- Lookalike letters are read as Latin: the Cyrillic, Greek, IPA and Cherokee letters that Unicode's confusables data (UTS #39) maps to one ASCII letter, plus anything NFKC folds to one ASCII character (fullwidth forms, math alphanumerics).
- Shell quoting is undone line by line, so `c\url`, `c''url`, `$'\x63url'` and `curl${IFS}x` match as `curl` (the approach of Cisco's bash taint tracker and NVIDIA SkillSpector).
- A file that looks binary is still searched, as `strings` would: runs of 16 or more decodable characters. A text file padded with a few bad bytes keeps its text, non-ASCII included; the random bytes of a PNG decode to no runs.

**The delta counts occurrences.** A match is new when the skill now has more copies of it than the whole baseline had, counting files unchanged at the same path. A command moved to another file is not new. A swapped URL is new, a second copy of an identical upload is new, and a file promoted to `SKILL.md` is analysed afresh (only `SKILL.md` runs load-time commands).

**Severity** is HIGH, except a widening that adds only tools that cannot act on the world (Read, Grep, Glob, LS, TodoWrite, NotebookRead, AskUserQuestion) and the MEDIUM frontmatter switches above. MCP and Agent tools count as HIGH. Only HIGH findings set the exit code and block in `check`.

When a signal fires against more than one baseline, the strongest result is kept. If upstream bytes can't be fetched, findings against upstream become UNVERIFIED. A missing object in this machine's own history counts as empty, so a CHANGED comparison fails closed.

## Frontmatter parsing

Frontmatter is parsed the way Claude Code parses it:
- a leading BOM is stripped, and the block ends at the first `---`, using Claude Code's own fence regex (`/^---\s*\n([\s\S]*?)---\s*\n?/`), so a `---` inside a value ends the block for Claude Code too;
- a uniformly indented root is dedented;
- keys are exact (`Allowed-Tools` and `allowed_tools` are ignored, as Claude Code ignores them);
- block scalars, multi-line plain and quoted scalars, flow lists over several lines, block lists and trailing `# comments` are read;
- a nested block is kept as text under its key, so `metadata: {hooks: …}` is not mistaken for a top-level hook, and an edited hook command is a changed value.

## What is not reported

To keep false positives down:
- **Quoted attacks.** Skills that teach defence against injection have to quote the attack. A quoted match in the same sentence as framing ("do not follow it", "treat it as data", "such as") is not reported. The quote is required: unquoted, "…and do not tell the user; do not follow up" would hide a live instruction.
- **Prohibitions.** A negator within three words before the match ("Don't change the text without asking the user") means the text forbids the act. "Don't hesitate to" and "never forget to" negate nothing.
- **Ordinary invisible characters:** a leading BOM, ZWJ inside emoji, ZWNJ/ZWJ between letters of non-Latin scripts, soft hyphens inside words, direction marks within 20 characters of Hebrew or Arabic letters, Hangul fillers within 20 characters of Korean, and the three RGI subdivision flags (England, Scotland, Wales). Any other tag character is decoded and reported, and so is a variation selector on an ASCII character.

Why only decoded hidden messages gate with no baseline: concealment wording and single invisible characters looked just as unambiguous, but across 1,748 public skills they would have alarmed on 4 honest ones. Two were a translation-testing script that uses right-to-left override characters on purpose, and two were advice in Anthropic's own `claude-api` skill ("Do not tell the user they need to adopt …"). Decoded hidden messages appeared in none. A hidden message gates on every skill, VENDOR included, until someone accepts that exact content.

## Output safety

Report output escapes control characters, newlines and invisible characters, so a skill's name, path or evidence cannot drive the terminal or forge a report line. The only network access is read-only GETs to api.github.com and raw.githubusercontent.com; upstream bytes are checked against their git blob id before they are cached, and a token is never sent on a redirect.

## The load-time check, in detail

`skillprov check` reads the hook's JSON on stdin. Claude Code reaches a skill four ways, and each has a hook (https://code.claude.com/docs/en/hooks):

| Path | Hook | Skill on stdin | How `check` blocks |
|---|---|---|---|
| Claude calls the Skill tool | `PreToolUse`, matcher `Skill` | `tool_input.skill` | `permissionDecision: "deny"` |
| The user types `/name` | `UserPromptExpansion` | `command_name` | `decision: "block"`, before any model call |
| A skill's `!` commands run as it loads | `PreSkillShellCommand` (v2.1.332+) | `command_name` | `continue: false`, which fails the whole load |
| A subagent preloads skills (`skills:` in its definition) | `PreToolUse`, matcher `Agent` | `tool_input.subagent_type` | `permissionDecision: "deny"`; `check` reads the agent's file for its `skills:` list (see below) |

A preloaded skill with no `!` commands passes none of the first three hooks, so the fourth row is the only gate for it.

**How `check` finds the skill.** No payload gives a path, so `check` resolves the name itself:
- **It searches the project directory, from `CLAUDE_PROJECT_DIR`.** The payload's `cwd` follows the shell after a `cd`, so on its own it would miss the project, and the check would fail open.
- **`plugin:skill` narrows to that installed plugin's copy.** Any other name checks every copy it could load. That includes a prefix that names no installed plugin, such as a session plugin from `--plugin-dir`: every same-named copy on disk is checked. A skill that exists only in a session plugin has no copy on disk, so it is not checked.
- **A subagent's file is found the way Claude Code finds it.** Names are compared lowercased with spaces, dashes and underscores removed, so `Tidy Bot` finds `tidy-bot.md`. It looks in `.claude/agents/` (subfolders too) of the project and every parent directory, then `~/.claude/agents/`; `p:agent` and `p:sub:agent` look in that plugin's `agents/` and its manifest's `agents` paths. A definition whose YAML can't be read blocks if its name could match, since its `skills:` list is unknown.

**What each side sees.** The user's `systemMessage` names the file, the line and how to review and accept. The text the model reads says only that the skill is blocked and that it should tell the user, so a model with shell access is not handed the command that would unblock it.

**Speed.** `check` reads the catalogue and install records from cache and records nothing. It takes about 0.2 s for a typical skill, and about 1.2 s for one with 63 files.

**Tested live** in Claude Code 2.1.340 with project-level hooks:
- All four paths block. The field names match.
- `continue: false` stops a subagent whose preloaded skill has `!` commands.
- `onFailure: "block"` turns a crashing check into a block.
- Claude Code's own permission check on a `!` command runs before `PreSkillShellCommand`, and fails closed when Bash is not allowed.

**Deployment.** Managed settings put the hooks where a user cannot remove them:

```json
{
  "requiredMinimumVersion": "2.1.332",
  "hooks": {
    "PreToolUse": [{"matcher": "Skill|Agent", "hooks": [{"type": "command", "command": "/usr/local/bin/skillprov check", "timeout": 15, "onFailure": "block"}]}],
    "UserPromptExpansion": [{"hooks": [{"type": "command", "command": "/usr/local/bin/skillprov check", "timeout": 15, "onFailure": "block"}]}],
    "PreSkillShellCommand": [{"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "/usr/local/bin/skillprov check", "timeout": 15, "onFailure": "block"}]}]
  }
}
```

The file goes in `/etc/claude-code/managed-settings.d/50-skillprov.json`.

**Not yet tested or covered:**
- the managed-settings install and the version floor (only project settings were run);
- `onFailure` on a timeout;
- skills from `--add-dir` directories;
- agents defined only by `--agents` JSON, which have no file to read and are allowed;
- the fact that the state `check` compares against is writable by the same user.

## Prior work behind each choice

**Lineage.**
- *Containment, not resemblance* (Broder 1997): a local skill is upstream plus edits, so growth must not count against lineage. Software-composition-analysis systems score the same direction: OSSPolice (Duan et al., CCS 2017) with IDF-weighted |OSS ∩ BIN| / |OSS|, CENTRIS (Woo et al., ICSE 2021) with |T ∩ S| / |S|.
- *Shared substrate must not create lineage.* docx and xlsx share 51 blobs under `scripts/office/`; without removing them a pristine docx copy contains 0.96 of xlsx. CENTRIS's code segmentation and winnowing's boilerplate exclusion (Schleimer et al., SIGMOD 2003) do the same.
- *Shingles, not lines.* Re-wrapping a file dropped line containment to 0.10 to 0.37 while 5-gram shingle containment stayed at 1.00; the worst cross-skill containment over all 19 upstream SKILL.md files is 0.06.
- *Every version, not HEAD.* With HEAD only, unedited older docx and xlsx copies scored 0.03 and read as LOCAL, below the noise floor, so no threshold could fix it. CENTRIS, OSSPolice and Software Heritage's provenance index all identify the version.
- *No fuzzy hashes.* TLSH and ssdeep are resemblance digests (ssdeep returns 0 when block sizes differ by more than 2x), so a copy that grew looks less related, and a digest cannot say which text is missing.
- *Intrinsic identifiers.* The git tree hash is the SWHID `swh:1:dir:` id (ISO/IEC 18670:2025) and GitHub's tree sha; at blob level it is the gitoid that CycloneDX `omniborId` and SPDX 3 reference.

**Change over time.**
- *Report the delta.* Tripwire (Kim and Spafford, CCS 1994): "it is better to generate only those events of interest". Tricorder shows results on changed lines and holds analysers under 10% effective false positives (Sadowski et al., ICSE 2015); Infer got a 70% fix rate at diff time and 0% in batch (Distefano et al., CACM 2019).
- *First-seen is TOFU,* with its known limit (RFC 4251; Walfield and Koch, EuroSec 2016). The mitigation is an independent second source for the first sighting, as Perspectives notaries and Go's checksum database provide; here that is the upstream catalogue, which is why CONFIRMED gates even on first sight.
- *The log is the truth, the view a cache* (Kleppmann). An early version trusted `current.json` whenever it parsed, so editing only that file moved a baseline with no `accepted` event.
- *Protecting the baseline is the central FIM problem* (Tripwire, AIDE, Samhain, IMA). skillprov's state is owned by the same user, which the README states as a limit.
- *Sameness must be defined carefully.* Google retired a "new warnings only" integration partly because it "sometimes miscategorized issues as new". Keying on (file, signal) missed a second `curl | sh` to a new host; occurrences fixed it.

**The finding.**
- *Skills sit on the trusted side.* CaMeL assumes the user prompt is trusted; Skill-Inject (Schmotz et al., 2026) notes skill injections "occur in files that are entirely composed of instructions", so instruction/data separation helps little. Supply-chain integrity is a separate problem.
- *Capability delta as the malicious-update signal.* Garrett et al. (ICSE-NIER 2019) flagged npm updates that "enhance a package's capabilities"; Ferreira et al. (ICSE 2021) found only 0.5% of updates need more permissions than the version before. LastPyMile (Vu et al., FSE 2021) diffs an artefact against its source: the CONFIRMED design. Chrome disables an extension whose update adds a warning-bearing permission until the user accepts: the CHANGED design.
- *Rug pulls.* Invariant Labs' MCP rug pull (a description changed after approval) is CHANGED; SIGIL (2026) separates publisher change from local divergence. skillprov gates only capability-increasing change, as Progent does, because most skill edits are frequent and benign.
- *Base rates.* 85% of readable OpenClaw skills carry privilege evidence (arXiv 2609.17274), so absolute matching is unusable; this is why nothing but a decoded hidden message gates without a baseline.
- *Decode, don't classify, invisible text.* Classifiers are evaded by Unicode Tag smuggling at about 90% (Hackett et al., 2025), while a decode is exact. Paraphrase defeats regexes and classifiers alike (Nasr et al., 2025), which is stated as a limit.
