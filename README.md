# bash-permissions — a Pi extension

Asks for your approval before the Pi coding agent runs **any** shell command, unless the command
matches your personal allowlist. GCP commands (`gcloud`, `bq`, `gsutil`) get stricter rules.

It is a safety control and is built to **fail closed**: if it can't be sure a command is safe,
it asks.

---

## What you'll see

When the agent wants to run something that isn't allowlisted, Pi shows a prompt:

```
🔐 The agent wants to run a shell command:

  ls && rm -rf build

What each part does:
  • ls — list files and folders
  • rm -rf build — delete files or folders (recursive, forced)

Approval needed because:
  • not in allowlist: rm -rf build

→ Allow once    run it this time only
  Always allow  pick a rule to save, then run it
  Deny          block it and tell the agent you said no

↑↓ choose  enter select  esc deny
```

| Choice | Effect |
|---|---|
| **Allow once** | Runs this command, this time only. |
| **Always allow** | You pick a rule (e.g. `rm -rf build`, `rm -rf`, or `rm`), it's saved to your allowlist, and the command runs. |
| **Deny** | Blocks the command. The agent is told `User denied: <command>` so it can adjust. |

**What each part does.** Every part of the command (split on `&&`, `||`, `;`, `|`) gets a
one-line, plain-language explanation from a built-in list of common commands and subcommands
(`git push`, `terraform apply`, `uv sync`, …). Risky flags are called out, e.g. `(recursive, forced)`,
`(edits files in place)`, `(auto-confirms)`. Wrappers such as `sudo` and `timeout` explain the
command they run. Unknown commands say so. The explanation is a reading aid only: it never changes
what gets approved.

**Scrolling.** The full command is always shown, never shortened. When the prompt is taller than
the terminal, the top part scrolls while the choices stay put at the bottom:

| Key | Action |
|---|---|
| `↑` / `↓` | Move between choices |
| `PgUp` / `PgDn` | Scroll a page |
| `Shift+↑` / `Shift+↓` | Scroll one line |
| `Home` / `End` | Jump to the top / bottom |
| `Enter` | Select |
| `Esc` | Deny (in the rule picker: go back) |

A `── ↑ 8 more above · ↓ 3 more below ──` line shows where you are.

**Picking a rule, and going back.** After **Always allow**, each candidate rule has a one-line note
on what it would allow:

```
Rule to add for:

  unset VIRTUAL_ENV
  • remove a shell variable or function

→ unset VIRTUAL_ENV  only this exact command (extra arguments also allowed)
  unset              every "unset" command, with any arguments
  ← Back             return to Allow once / Always allow / Deny
  Cancel (deny)      block this command
```

**← Back** (or `Esc`) returns to the Allow once / Always allow / Deny prompt, so you can still pick
**Allow once** instead. When a command needs several rules, Back steps to the previous rule.

"Always allow" is only offered when a rule would actually help. It is **not** offered for
mutating GCP commands, protected projects, or risky shell constructs (see below).

---

## Install (new teammate)

### 1. Prerequisites
- Pi installed and working (`pi --version`).
- Node.js ≥ 22.6, only needed to run the tests.

### 2. Clone the extension into Pi's global extensions folder

```bash
mkdir -p ~/.pi/agent/extensions
git clone https://github.com/senthil-gunasekaran/pi-bash-permissions.git ~/.pi/agent/extensions/bash-permissions
```

To update later:

```bash
git -C ~/.pi/agent/extensions/bash-permissions pull
```

Then run `/reload` in Pi (or restart it).

You should end up with:

```
~/.pi/agent/extensions/bash-permissions/
├── index.ts                  # the extension (Pi loads this automatically)
├── index.test.ts             # tests
└── README.md
```

> Keep it in a **subfolder**. Pi auto-loads every top-level `*.ts` in `~/.pi/agent/extensions/`,
> so dropping `index.test.ts` there directly would load the tests as an extension.

### 3. Create your allowlist

```bash
[ -e ~/.pi/agent/permissions.json ] || cat > ~/.pi/agent/permissions.json <<'EOF'
{
  "allow": [
    "git status",
    "git diff",
    "git log",
    "ls",
    "pwd",
    "npm test",
    "gcloud projects list",
    "gcloud config list",
    "gcloud auth list",
    "gcloud compute instances"
  ],
  "gcp": {
    "protectedProjects": ["acme-prod"]
  }
}
EOF
```

(The `[ -e … ] ||` guard keeps an existing allowlist from being overwritten.)

Then edit `~/.pi/agent/permissions.json` (see [Configuration](#configuration)). Set
`protectedProjects` to the team's production GCP projects.

Skipping this step is safe: with no file, the allowlist is empty and every command prompts.

### 4. Load it

- Start Pi, **or**
- in a running Pi session, type `/reload`.

Extensions are only picked up at startup or on `/reload`.

### 5. Check it works

Ask the agent: *"Run exactly this bash command: `ls && rm -rf build`"*.
You should get the approval prompt. Choose **Deny**.

---

## Configuration

File: `~/.pi/agent/permissions.json`

```json
{
  "allow": [
    "git status",
    "git diff",
    "git log",
    "ls",
    "npm test",
    "gcloud projects list",
    "gcloud compute instances"
  ],
  "gcp": {
    "protectedProjects": ["acme-prod"]
  }
}
```

### How rules match
- A rule is a **command prefix, matched on whole words**:
  `git status` matches `git status -s`, but not `git statusx` or `git stash`.
- Compound commands are split on `&&`, `||`, `;`, `|`, `&` and newlines.
  **Every** part must match a rule: `ls && rm -rf build` prompts even though `ls` is allowed.
- Extra whitespace is ignored.
- Rules cannot contain shell characters such as `; & | < > ( ) $` or quotes.

### Always prompts, whatever the allowlist says
- Command substitution: `$(...)`, backticks
- Output redirection to a file: `>`, `>>`, `&>` (`2>&1` and `>/dev/null` are fine)
- Here-docs `<<`, process substitution `<(...)`, subshells `( ... )`
- `eval`, `exec`, `source`, `bash -c` / `sh -c` / `zsh -c` ...
- `find ... -exec / -delete`

### If the file is broken
Pi shows a warning and **all allow rules are ignored** (everything prompts) until you fix it.
Protected projects are still enforced. A broken file is never treated as "allow everything".

### Pick rules carefully
A rule allows everything that starts with it. `git` allows `git push --force`; `python` allows
any script. Prefer narrow rules such as `git status`, `npm test`.

---

## GCP commands

Applies to `gcloud`, `bq`, `gsutil` and `gcloud storage`.

| Type | Examples | Behaviour |
|---|---|---|
| Read-only | `list`, `describe`, `get`, `get-iam-policy`, `get-value`, `show`, `ls`, `head`, `cat` | Normal allowlist rules |
| Mutating | `create`, `delete`, `deploy`, `set-iam-policy`, `cp`, `rm`, **any `bq query`** ... | **Always** prompts; only *Allow once* / *Deny* |
| Unknown verb | `gcloud alpha frobnicate thing` | Treated as mutating |
| Protected project | anything targeting a `protectedProjects` entry | **Always** prompts, with a ⚠️ warning |

Every GCP prompt shows the **target project** and **account**, read from flags
(`--project`, `--account`, `--impersonate-service-account`) or, failing that, from your local gcloud
config files (`~/.config/gcloud`). No network calls are made. If the project can't be worked out,
it shows `unknown` and prompts.

---

## The `/permissions` command

Type `/permissions` in Pi to:
- see your allowlist and protected projects,
- see any config warnings,
- remove an allowlist rule,
- review a project-level allowlist (see below).

---

## Auto mode (no checks)

Turns off all bash checks: allowlist, GCP checks, protected projects. Every command runs without a prompt.

- `/auto` toggles it; `/auto on` / `/auto off` set it explicitly.
- `pi --auto` starts a session with it on.
- While it is on, the footer shows `⚠️ AUTO (bash unchecked)`.
- It is kept in memory only and resets when Pi restarts.

## Project-level allowlist (optional)

A repo can include `.pi/permissions.json` (same format). Because a cloned repo could ship its
own allowlist, its rules only load when:
1. the project is trusted in Pi, **and**
2. you approve that exact file (Pi asks at session start, or via `/permissions`).

If the file changes, you're asked again. A project file's `protectedProjects` are always applied,
since they can only add restrictions. Approvals are stored in
`~/.pi/agent/permissions-trusted-projects.json`.

---

## Non-interactive mode

In print (`pi -p`), JSON or RPC mode there's nobody to ask, so any command that needs approval is
**blocked**, and the agent is told why. Allowlisted commands still run. To let a script run a
command, add a rule for it.

---

## Running the tests

```bash
cd ~/.pi/agent/extensions/bash-permissions
node --test --experimental-strip-types index.test.ts 2>&1 | tail -8
```

Expect `# fail 0`. (On Node ≥ 23.6 the `--experimental-strip-types` flag is optional.)

## Secret scanning (dev tooling)

Python is used only for dev tooling, managed with [uv](https://docs.astral.sh/uv/).
The extension itself needs no Python.

```bash
uv sync                                              # create .venv with dev tools
uv run detect-secrets scan --baseline .secrets.baseline
uv run detect-secrets audit .secrets.baseline        # review any new findings
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Nothing ever prompts | Run `/reload` or restart Pi. Check the folder is `~/.pi/agent/extensions/bash-permissions/index.ts`. Look for load errors on startup. |
| Every command prompts | Check for a "malformed" warning; validate the JSON in `~/.pi/agent/permissions.json`. |
| Commands I type with `!` don't prompt | By design: only commands the **agent** runs are gated. |
| GCP prompt says `project: unknown` | Run `gcloud config list` in a terminal to check your active config, or pass `--project`. |
| Prompt shows the command but no choices | The choices are below the visible area. Maximise or scroll the terminal panel. Long commands are now shortened; run `/reload` if you still see full multi-page commands. |
| Commands are checked twice | The extension is installed both globally and in a project's `.pi/extensions/`. Keep one. |

---

## Known limitations

- Another extension loaded **after** this one could change a command after it was approved.
- Only Pi's `bash` tool is gated. Commands run by other tools (custom tools, MCP servers) and
  commands you type with `!` are not.
- Broad rules (`python`, `node`, `make`, `xargs`, `env`, `git`) can run anything those programs run.
- Some safe commands still prompt: `>` inside quotes, `FOO=1 cmd`, `/usr/bin/git ...`.
- GCP verb detection is heuristic. A resource named like a verb (`delete-me`) is treated as
  mutating; a rare unknown verb followed by `list` could be treated as read-only.
- `CLOUDSDK_*` variables set only in your shell profile aren't seen; gsutil's boto config isn't read.
