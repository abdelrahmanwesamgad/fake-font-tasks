# Rules on normal projects

Made by `measure/run.sh` on 2026-12-29. The projects and commits are in `projects.txt`: the 200 most starred repositories on GitHub on 29 December 2026, and google/fonts. The rules were not changed after looking at them.

| | |
|---|---|
| Projects read | 201 |
| Projects not downloaded | 0 |
| Font files checked with YARA | 5536 |
| `.vscode/tasks.json` files checked with Semgrep | 41 |
| of these with a folder-open task | 1 |
| YARA hits (files) | 4 |
| Semgrep hits | 0 |

## Every hit and every problem

- YARA: vuejs/vue `packages/server-renderer/test/fixtures/test.woff2` (0 bytes) disguised_font_webfont 
- YARA: pingdotgg/t3code `.repos/alchemy/packages/cloudflare-runtime/src/rolldown/test/fixtures/module-rules/font.ttf` (4096 bytes) disguised_font_sfnt 
- YARA: pingdotgg/t3code `.repos/alchemy/packages/integration-tests/test/Cloudflare/Workers/fixtures/module-rules/font.ttf` (256 bytes) disguised_font_sfnt 
- YARA: django/django `tests/staticfiles_tests/project/documents/cached/css/fonts/font.eot` (20 bytes) disguised_font_eot 
- Semgrep read 41 files and could not read 0

Public log: https://github.com/abdelrahmanwesamgad/fake-font-tasks/actions/runs/52609204879
