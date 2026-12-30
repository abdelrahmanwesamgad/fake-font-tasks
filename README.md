# Fonts that are not fonts: 51 public repositories that can run a disguised script when you open and trust the folder

Abdelrahman Wesam Gad, December 2026. AI agents (Claude Code) did the searching, file checks and drafting at my direction.

## Summary

- The sample is 287 public GitHub repositories with a VS Code task set to start when the folder opens.
- In **51 of them**, that task runs `node` on a file named like a font, such as `fa-solid-700.ttf`. None of the 51 files starts like a font. All are script text.
- The repositories belong to 45 accounts. I do not know which owners are victims, so none is named.
- All 51 were reported to GitHub from my account on 22 December 2026. On 24 December all 51 repositories were still public, and 48 still had the file. On 30 December all 51 were still public and 47 still had it. I have no answer from GitHub on record.
- Those 48 come down to 23 distinct files. The hashes are below.

## What was already known

The trick is not my discovery.

- OpenSourceMalware [described it in January 2026](https://opensourcemalware.com/blog/contagious-code-fake-font). By April it had [counted 1,951 repositories](https://opensourcemalware.com/blog/polinrider-rides-again) in a related campaign that it attributes to North Korea.
- JFrog [found it in hijacked npm packages](https://research.jfrog.com/post/hijacked-npm-vscode-tasks-blockchain/) in June 2026.
- In October 2026, [94 repositories](https://cyberpress.org/ghostaction-hackers-infect-94-github-repositories/) were reported in an operation named GhostAction. That report found no shared indicators linking it to the earlier campaign.

This adds a small December 2026 snapshot, which shows the files are still easy to find, and 23 file hashes. None of the hashes appears in the four articles above. I don't know who is behind these 51.

## How it works

1. The repository has a `.vscode/tasks.json` with a task set to `"runOptions": { "runOn": "folderOpen" }`.
2. Its command is `node <path>/public/fonts/fa-solid-700.ttf`. Node runs a file with an unknown extension as a normal script, unless the nearest `package.json` says `"type": "module"`.
3. You open the folder and trust it. Since VS Code 1.109 (February 2026) automatic tasks are off by default, but VS Code asks once per workspace until you have a setting of your own. Choosing "Allow and Run" saves the setting `on` for your user, so it applies to every trusted folder. Earlier versions had them on.

## Method and limits

- **Sample:** the first 300 results of one GitHub code search, which gave 287 repositories. It isn't random, so it says nothing about GitHub as a whole. The exact search is withheld because it is a ready list of their repositories. Researchers can ask for it through "Report a vulnerability" on the Security tab of [agentaudit](https://github.com/abdelrahmanwesamgad/agentaudit).
- **Check:** for each task that ran a font, image or media file as a program, the file's first bytes were compared with real font signatures, and it was noted whether the content is text. No file was run. A script that starts with valid font bytes would be missed.
- **Not analysed:** the files were read as bytes, never run, decoded or de-obfuscated. What they do is unknown. What is verified: the files are not fonts, and the tasks are set to start them when the folder opens. Whether they really run was not tested. That they are malicious is a judgment based on those facts and the published cases.
- **Not recorded:** whether each project's nearest `package.json` says `"type": "module"`. Where it does, node may refuse the file.
- **Dates:** some commits that add these files are dated as early as 2020. Commit dates can be set to anything, and I did not check GitHub's activity log, so I don't know when the files arrived.

## Check your own projects

Run this in the folder that holds your projects. It runs nothing.

```bash
grep -rl --include=tasks.json --include='*.code-workspace' folderOpen .
find . -type f \( -iname '*.ttf' -o -iname '*.otf' -o -iname '*.woff' -o -iname '*.woff2' -o -iname '*.eot' \) -exec file {} + | grep -vE ': +(TrueType|OpenType|Web Open Font|Embedded OpenType)'
```

Read any task the first command lists. Inspect anything the second one lists; Git LFS pointers and saved error pages show up too. It misses odd endings: one of the 23 files is named `.orc`. [agentaudit](https://github.com/abdelrahmanwesamgad/agentaudit) flags a disguised file when an auto-run task, hook or MCP server would run it.

If you find one, don't open that folder in an editor. If you already opened and trusted it, assume the machine may be compromised, and change your passwords and keys from a clean one. To stop VS Code from asking at all, set `"task.allowAutomaticTasks": "off"` yourself.

## Detection rules

The rules and tests are in `rules/` and `tests/`. Run all tests with:

```bash
tests/run.sh
```

The script runs `yara` on `tests/samples/` with `rules/disguised-font.yar` and runs `semgrep` on `tests/tasks/` with `rules/folder-open-font-task.yml`. It checks every expected hit and expected non-hit and exits non-zero on failure.

YARA:

```bash
yara -d filename=path/to/file.ttf rules/disguised-font.yar path/to/file.ttf
```

`filename` is an external variable. The rules fire when the name ends in `.ttf`, `.otf`, `.woff`, `.woff2` or `.eot` and the first bytes are not a real font signature, or for `.eot`, when the magic `0x504C` is not at offset 34. `disguised_font_javascript` is the higher confidence rule; it also requires the start of the file to be text with `require(`, `module.exports`, `function`, `const`, `eval` or `global`. Git LFS pointer text and HTML error pages do not fire. It misses a script with valid font bytes in front: `tests/samples/font-prefix-script.ttf` is expected to produce no hit. When the file does not use those JavaScript words it only hits the medium confidence rule, as `tests/samples/plain-text.ttf` shows. Only those five extensions are checked; `tests/samples/plain-text.orc` is expected to produce no hit.

Semgrep:

```bash
semgrep --config rules/folder-open-font-task.yml .
```

The rule fires on a `tasks.json` task with `runOn` set to `folderOpen` whose command or args run `node`, `bun`, `deno`, `python` or `sh` on a path ending in a font, image or media extension. Comments in the file are fine; `tests/tasks/bad-comments` checks that. It misses a script with any other file ending, a command built from variables, an argument written as an object with `value` and `quoting`, and tasks inside a `.code-workspace` file. Semgrep skips folders named `tests` and files listed in `.gitignore` unless you change that.

### Measured on 29 December 2026

- **YARA:** 1,988 different font files on one Mac (1,159 ttf, 148 otf, 204 woff, 445 woff2, 32 eot). 3 hits, none of them an attack: two test files named `font.ttf` that are not fonts, and one empty woff2 file.
- **Semgrep:** 10 different `tasks.json` files on the same Mac. 0 hits. None of them had a folder-open task, so this says very little.
- **On projects the rules were not tuned on:** the 200 most starred GitHub projects and google/fonts, 5,536 font files. YARA flagged 4, all fake or nearly empty test files, no real font. Semgrep flagged none of 41 `tasks.json` files, but only 1 of them starts when the folder opens, so that number says little. [Every hit](measure/results.md).
- The rules were not run on the 48 files from this research. The hits in `tests/` are harmless samples made for this repository.

## The 23 files

Also as a [CSV file](fake-font-hashes.csv).

| SHA-256 | Bytes | Repositories | File names |
|---|---|---|---|
| `9c8ce22f071692238b1249c48f29f0eb714da118104a371fecc62f92858a1ebc` | 31,262 | 6 | fa-solid-700.ttf |
| `c004d467367957a2b5f0970d409f12de26c03c076a1ebea5cc63409ca7d5164e` | 30,696 | 4 | fa-solid-600.ttf, fa-solid-700.ttf |
| `16547a67432ad4e57c7b3003d5df656197f159a411e99f719100a0e29a6e03d0` | 30,818 | 4 | fa-solid-700.ttf |
| `b1298a1a225e1483b3e2f8a31bd335a0e676c5bb84bebea9391c4d8272f457b3` | 31,850 | 4 | fa-solid-600.ttf, fa-solid-700.ttf |
| `09b5fefc3c7b9119169b8688798f8c0540172239e3af85614b39b3c9b2e61e21` | 30,890 | 3 | fa-solid-600.ttf |
| `02317b2af81ed3ce3effabbbe53c224fe3543ae4f9de9822b96e4444f51ab7b7` | 30,906 | 3 | fa-solid-700.ttf |
| `46c1b51387bd2b6b5351e912c6e7e6d059066798a33291ff9369b90422435d5d` | 30,865 | 3 | fa-solid-700.ttf |
| `b1b7e39cd73f3d26ca4d9a7d335730f1d5c23db022b17c76248eb2475a985cea` | 27,525 | 2 | fa-brand-400.woff, fa-brands-400.ttf |
| `b7661c120678e449291850a62ad7546d9658395cf8db031d726d8739e4d9557a` | 31,263 | 2 | fa-solid-700.ttf |
| `c902ab935d4280e4a2e0ce7808772618cf2871dd845554ebf35ce26ca7a2d325` | 27,296 | 2 | fa-brand-400.woff |
| `c294a6546adfc9be64e4da4c6ee21fe5b0fd398818f928f5a3011c1d905ddd7e` | 40,338 | 2 | fa-solid-900.woff2 |
| `50bfd62d524302a5981578b519d335ea48cd7f0a4e6c0d4d1314de14e259f9d5` | 31,345 | 2 | fa-solid-700.ttf |
| `1aa3b4e8c7ccaf950f6876f36dfa2a4d138c75257592c4a618f93a20c7ead803` | 37,717 | 1 | fa-solid-400.woff2 |
| `2a49da7f9ebaba83d77780df22a0eb1bf4a9305aa895b9b047a98f47b23f7557` | 31,078 | 1 | fa-solid-700.ttf |
| `b07c54a3ece7e0ea346d15b2444129762c247f6bfa65bd178f1755956e2c1856` | 40,338 | 1 | fa-solid-900.woff2 |
| `507e393883e61eafe9054aa95b83d8a57760adac11aa375e076eead186c4c72a` | 40,136 | 1 | fa-solid-900.eot |
| `1fd44e006879a1fc04dea6e5ff372646f0600f632c99e18cfa6e19c0b4c27181` | 27,729 | 1 | fa-brands-400.ttf |
| `b372ee9ef8aa031700b9abae1aacb4da04cae6aee4dfae6d13d795af1c975156` | 40,338 | 1 | fa-solid-900.woff2 |
| `559288f24baefec7fe1b3b4fe434fa5568025036ad5f00f4fcb3dd7e4926c66c` | 38,775 | 1 | fa-solid-900.woff2 |
| `86ea5244bf3cce292f3024ed0cf5f9d8e2d69c59d369fdf6d6f49afb44b28af1` | 27,039 | 1 | fa-brands-400.ttf |
| `e7f02cf741c531ea7c69685988ffe9217dd63512a7164325a7502b9a25c1b489` | 31,184 | 1 | fa-solid-600.ttf |
| `748cd8ad3fbde64647ef71982860f4b898b9591c2bd7de0d571755da3e0658d5` | 30,933 | 1 | fa-brand-400.orc |
| `8fef3b4c128d19abcba1bb3b221e9228b4d7c999d67d6a062033b2c92ea4ea16` | 37,661 | 1 | fa-solid-900.woff2 |

## License

Free to use, change and share, but not to sell. The code and the data are public. The exact terms are the MIT License plus the Commons Clause, in [LICENSE](LICENSE).
