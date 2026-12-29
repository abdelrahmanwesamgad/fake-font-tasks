#!/usr/bin/env bash
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
YARA_RULES="$ROOT/rules/disguised-font.yar"
SEMGREP_RULES="$ROOT/rules/folder-open-font-task.yml"
SAMPLES="$ROOT/tests/samples"

passes=0
failures=0

check_yara() {
  local name="$1"
  local expected="$2"
  local file="$SAMPLES/$name"
  local out got

  if ! out=$(yara -d "filename=$name" "$YARA_RULES" "$file" 2>&1); then
    echo "FAIL yara $name: yara error: $out"
    failures=$((failures + 1))
    return
  fi

  out=$(printf '%s\n' "$out" | grep -v '^warning: ' || true)
  got=$(printf '%s\n' "$out" | awk 'NF {print $1}' | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" = "$expected" ]; then
    echo "PASS yara $name -> ${got:-no hits}"
    passes=$((passes + 1))
  else
    echo "FAIL yara $name: expected [$expected], got [$got]"
    failures=$((failures + 1))
  fi
}

check_semgrep() {
  local name="$1"
  local expected="$2"
  local out count

  if ! out=$(SEMGREP_SEND_METRICS=off semgrep --json --quiet --metrics=off --disable-version-check \
      --config "$SEMGREP_RULES" "tests/tasks/$name/tasks.json" 2>/dev/null); then
    echo "FAIL semgrep $name: semgrep command failed"
    failures=$((failures + 1))
    return
  fi

  if ! count=$(printf '%s' "$out" | python3 -c 'import json, sys
data = json.load(sys.stdin)
print(len(data.get("results", [])))' 2>/dev/null); then
    echo "FAIL semgrep $name: could not parse semgrep JSON output"
    failures=$((failures + 1))
    return
  fi

  if [ "$count" = "$expected" ]; then
    echo "PASS semgrep $name -> $count hit(s)"
    passes=$((passes + 1))
  else
    echo "FAIL semgrep $name: expected $expected hit(s), got $count"
    failures=$((failures + 1))
  fi
}

if command -v yara >/dev/null 2>&1; then
  check_yara plain-text.ttf "disguised_font_sfnt"
  check_yara js-words.ttf "disguised_font_javascript disguised_font_sfnt"
  check_yara plain-text.woff2 "disguised_font_webfont"
  check_yara disguised.eot "disguised_font_eot"
  check_yara valid-00010000.ttf ""
  check_yara valid-true.ttf ""
  check_yara valid-typ1.ttf ""
  check_yara valid-OTTO.otf ""
  check_yara valid-ttcf.ttf ""
  check_yara valid-wOFF.woff ""
  check_yara valid-wOF2.woff2 ""
  check_yara valid-EOT.eot ""
  check_yara lfs-pointer.ttf ""
  check_yara html-error.woff2 ""
  check_yara fake-lfs-comment.ttf "disguised_font_sfnt"
  check_yara fake-html-comment.woff "disguised_font_webfont"
  check_yara font-prefix-script.ttf ""
  check_yara plain-text.orc ""
else
  echo "FAIL yara: yara not found in PATH"
  failures=$((failures + 1))
fi

if command -v semgrep >/dev/null 2>&1; then
  check_semgrep good 0
  check_semgrep bad 1
  check_semgrep bad-command 1
  check_semgrep bad-comments 1
  check_semgrep bad-quoted 1
else
  echo "FAIL semgrep: semgrep not found in PATH"
  failures=$((failures + 1))
fi

echo "$passes passed, $failures failed"
if [ "$failures" -ne 0 ]; then
  exit 1
fi
exit 0
