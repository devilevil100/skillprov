#!/bin/sh
# Fetch the evaluation corpora as bare clones with blobs under 1 MiB (skillprov's
# TEXT_MAX). Nothing is checked out and nothing in them is ever run: the scripts
# read objects with `git cat-file`. About 250 MB.
set -u
here=$(cd "$(dirname "$0")" && pwd)
clone() {   # repo, subfolder
    dst="$here/data/$2$(echo "$1" | tr / _).git"
    [ -d "$dst" ] && return
    GIT_LFS_SKIP_SMUDGE=1 GIT_TERMINAL_PROMPT=0 git -c core.hooksPath=/dev/null -c protocol.file.allow=never \
        clone --quiet --bare --filter=blob:limit=1m "https://github.com/$1.git" "$dst" && echo "ok $1" || echo "FAIL $1"
}
for r in anthropics/skills anthropics/claude-code anthropics/claude-plugins-official openai/skills \
         vercel-labs/agent-skills obra/superpowers wshobson/agents addyosmani/agent-skills \
         alirezarezvani/claude-skills blader/humanizer cloudflare/security-audit-skill \
         ComposioHQ/awesome-claude-skills OthmanAdi/planning-with-files; do
    clone "$r" ""
done
for r in security-pride/MalSkills protectskills/MaliciousAgentSkillsBench aisa-group/skill-inject \
         aisa-group/promptinject-agent-skills ethz-spylab/agentdojo agencyenterprise/PromptInject \
         rudratoshs/buried-injections snyk-labs/toxicskills-goof zhiqiangwang4/MCPTox-Benchmark; do
    clone "$r" mal/
done
# MCPTox's response_all.json is 20 MB, over the blob limit, so it is read once on its own.
[ -f "$here/mcptox_response_all.json" ] || git -C "$here/data/mal/zhiqiangwang4_MCPTox-Benchmark.git" \
    show HEAD:response_all.json > "$here/mcptox_response_all.json" || echo "FAIL MCPTox response_all.json"
