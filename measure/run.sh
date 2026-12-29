#!/usr/bin/env bash
# Counts how often the two rules fire on normal projects. Downloads only font files and tasks.json files, at the commits in projects.txt. Runs nothing from them.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$here/.."; work="$(mktemp -d)"
export GIT_LFS_SKIP_SMUDGE=1 GIT_TERMINAL_PROMPT=0 SEMGREP_SEND_METRICS=off
out="$here/results.md"; hits="$work/hits.txt"; : > "$hits"; failed=0; projects=0; fonts=0; tasks=0; open=0
mkdir "$work/tasks"
while read -r name sha; do
  d="$work/repo"; mkdir "$d"
  if ! { git -C "$d" init -q && git -C "$d" remote add origin "https://github.com/$name" &&
    git -C "$d" sparse-checkout set --no-cone '*.ttf' '*.otf' '*.woff' '*.woff2' '*.eot' 'tasks.json' &&
    git -C "$d" fetch -q --depth 1 --filter=blob:none origin "$sha" && git -C "$d" checkout -q FETCH_HEAD; } 2>/dev/null; then
    echo "- not downloaded: $name" >> "$hits"; failed=$((failed + 1)); mv "$d" "$work/failed-$failed"; continue
  fi
  projects=$((projects + 1))
  while IFS= read -r -d '' f; do
    fonts=$((fonts + 1)); rel="${f#"$d"/}"
    if ! r=$(yara -d "filename=$(basename "$f")" "$root/rules/disguised-font.yar" "$f" 2>&1); then echo "- YARA error: $name $rel" >> "$hits"; continue; fi
    r=$(printf '%s\n' "$r" | grep -v '^warning' | awk 'NF {print $1}' | sort | tr '\n' ' ')
    [ -z "$r" ] || echo "- YARA: $name \`$rel\` ($(wc -c < "$f" | tr -d ' ') bytes) $r" >> "$hits"
  done < <(find "$d" -path "$d/.git" -prune -o -type f \( -iname '*.ttf' -o -iname '*.otf' -o -iname '*.woff' -o -iname '*.woff2' -o -iname '*.eot' \) -print0)
  while IFS= read -r -d '' f; do
    tasks=$((tasks + 1)); mkdir "$work/tasks/$tasks"; cp "$f" "$work/tasks/$tasks/tasks.json"; echo "$tasks $name ${f#"$d"/}" >> "$work/index.txt"
    if grep -q folderOpen "$f"; then open=$((open + 1)); fi
  done < <(find "$d" -path '*/.vscode/tasks.json' -type f -print0)
  mv "$d" "$work/done-$projects"; find "$work/done-$projects" -type f -delete
done < "$here/projects.txt"
semgrep --json --quiet --metrics=off --disable-version-check --no-git-ignore --config "$root/rules/folder-open-font-task.yml" "$work/tasks" > "$work/semgrep.json" || echo "- Semgrep did not finish" >> "$hits"
python3 - "$work" >> "$hits" <<'P'
import json, sys
w = sys.argv[1]; d = json.load(open(w + '/semgrep.json')); names = dict(l.rstrip('\n').split(' ', 1) for l in open(w + '/index.txt'))
for r in d['results']: print('- Semgrep:', names[r['path'].split('/')[-2]])
print(f"- Semgrep read {len(d['paths']['scanned'])} files and could not read {len(d['errors'])}")
P
{
  echo "# Rules on normal projects"; echo
  echo "Made by \`measure/run.sh\` on $(date -u +%F). The projects and commits are in \`projects.txt\`: the 200 most starred repositories on GitHub on 29 December 2026, and google/fonts. The rules were not changed after looking at them."; echo
  echo "| | |"; echo "|---|---|"
  echo "| Projects read | $projects |"; echo "| Projects not downloaded | $failed |"; echo "| Font files checked with YARA | $fonts |"
  echo "| \`.vscode/tasks.json\` files checked with Semgrep | $tasks |"; echo "| of these with a folder-open task | $open |"; echo "| YARA hits (files) | $(grep -c '^- YARA:' "$hits") |"; echo "| Semgrep hits | $(grep -c '^- Semgrep: ' "$hits") |"
  echo; echo "## Every hit and every problem"; echo; cat "$hits"
} > "$out"
cat "$out"
