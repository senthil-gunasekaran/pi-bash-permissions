// Run: node --test --experimental-strip-types index.test.ts   (Node >= 22.6; flag optional on >= 23.6)
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import bashPermissions, {
	CHOICE_ALLOW_ONCE,
	CHOICE_ALWAYS,
	CHOICE_BACK,
	CHOICE_CANCEL_RULE,
	CHOICE_DENY,
	clampScroll,
	classifyGcpCommand,
	describeRule,
	explainSegment,
	mainScreen,
	runApprovalFlow,
	viewportRows,
	evaluateCommand,
	formatPrompt,
	makeLocalGcpResolver,
	nextAutoMode,
	parseCommand,
	parseConfig,
	promptChoices,
	ruleMatches,
	suggestRules,
	updateAllowRules,
	type GcpDefaultsResolver,
	type PermissionsConfig,
	type Screen,
} from "./index.ts";

const resolver: GcpDefaultsResolver = () => ({ project: "dev-proj", account: "me@example.com" });

function decide(command: string, config: PermissionsConfig, r: GcpDefaultsResolver = resolver) {
	return evaluateCommand(command, config, r);
}

describe("allowlist: git status, ls, npm test", () => {
	const config: PermissionsConfig = { allow: ["git status", "ls", "npm test"], protectedProjects: [] };
	const cases: [string, "allow" | "prompt"][] = [
		["git status", "allow"],
		["git status -s", "allow"],
		["ls -la && git status", "allow"],
		["ls && rm -rf build", "prompt"],
		["git statusx", "prompt"],
		["ls $(rm -rf /)", "prompt"],
		["npm test > out.txt", "prompt"],
		["bash -c 'ls'", "prompt"],
		["  ls    -la  ", "allow"],
	];
	for (const [cmd, expected] of cases) {
		it(`${JSON.stringify(cmd)} -> ${expected}`, () => {
			assert.equal(decide(cmd, config).needsApproval, expected === "prompt");
		});
	}

	it("offers Always allow for a plain unlisted command", () => {
		const e = decide("ls && rm -rf build", config);
		assert.ok(promptChoices(e).includes(CHOICE_ALWAYS));
		assert.deepEqual(e.unmatchedSegments, [["rm", "-rf", "build"]]);
	});

	it("does not offer Always allow for substitution / redirection / sh -c", () => {
		for (const cmd of ["ls $(rm -rf /)", "npm test > out.txt", "bash -c 'ls'", "ls `id`"]) {
			assert.ok(!promptChoices(decide(cmd, config)).includes(CHOICE_ALWAYS), cmd);
		}
	});
});

describe("allowlist: GCP", () => {
	const config: PermissionsConfig = {
		allow: ["gcloud projects list", "gcloud compute instances", "ls"],
		protectedProjects: ["acme-prod"],
	};

	it("gcloud projects list -> allow", () => {
		assert.equal(decide("gcloud projects list", config).needsApproval, false);
	});

	it("gcloud compute instances list -> allow", () => {
		assert.equal(decide("gcloud compute instances list", config).needsApproval, false);
	});

	it("gcloud compute instances delete vm-1 -> prompt, no Always allow", () => {
		const e = decide("gcloud compute instances delete vm-1", config);
		assert.equal(e.needsApproval, true);
		assert.equal(e.allowAlways, false);
		assert.ok(!promptChoices(e).includes(CHOICE_ALWAYS));
		assert.equal(e.gcp[0].kind, "mutating");
	});

	it("gcloud compute instances list --project=acme-prod -> prompt with protected warning", () => {
		const e = decide("gcloud compute instances list --project=acme-prod", config);
		assert.equal(e.needsApproval, true);
		assert.equal(e.gcp[0].protected, true);
		assert.equal(e.gcp[0].kind, "read-only");
		assert.match(formatPrompt(e), /WARNING: targets PROTECTED project "acme-prod"/);
		assert.match(formatPrompt(e), /project: acme-prod/);
	});

	it("protected project as the active config default -> prompt", () => {
		const e = decide("gcloud compute instances list", config, () => ({ project: "acme-prod" }));
		assert.equal(e.needsApproval, true);
		assert.equal(e.gcp[0].protected, true);
	});

	it("bq query 'select 1' -> prompt, no Always allow", () => {
		const e = decide("bq query 'select 1'", config);
		assert.equal(e.needsApproval, true);
		assert.ok(!promptChoices(e).includes(CHOICE_ALWAYS));
		assert.equal(e.gcp[0].verb, "query");
	});

	it("gcloud alpha frobnicate thing -> prompt (unknown verb)", () => {
		const e = decide("gcloud alpha frobnicate thing", config);
		assert.equal(e.needsApproval, true);
		assert.equal(e.gcp[0].verb, "(unknown)");
		assert.equal(e.allowAlways, false);
	});

	it("ls && gcloud run deploy svc -> prompt", () => {
		const e = decide("ls && gcloud run deploy svc", config);
		assert.equal(e.needsApproval, true);
		assert.equal(e.allowAlways, false);
	});

	it("prompt shows project and account", () => {
		const text = formatPrompt(decide("gcloud compute instances delete vm-1 --account=ops@x.com", config));
		assert.match(text, /project: dev-proj/);
		assert.match(text, /account: ops@x\.com/);
	});

	it("unknown project shows 'unknown' and prompts", () => {
		const e = decide("gcloud projects list", config, () => ({}));
		assert.equal(e.needsApproval, true);
		assert.match(formatPrompt(e), /project: unknown/);
		assert.match(formatPrompt(e), /account: unknown/);
	});

	it("wrapped GCP command is treated as mutating", () => {
		const e = decide("CLOUDSDK_CORE_PROJECT=acme-prod gcloud compute instances list", config);
		assert.equal(e.needsApproval, true);
		assert.equal(e.gcp[0].kind, "mutating");
		assert.equal(e.gcp[0].protected, true);
	});
});

describe("GCP classifier", () => {
	const kind = (cmd: string) => classifyGcpCommand(parseCommand(cmd).segments[0])?.kind;
	it("read-only verbs", () => {
		for (const cmd of [
			"gcloud config list",
			"gcloud auth list",
			"gcloud config get-value project",
			"gcloud projects get-iam-policy p",
			"gcloud run services list",
			"gcloud storage ls gs://b",
			"bq ls",
			"bq show ds.t",
			"bq head ds.t",
			"gsutil ls gs://b",
			"gsutil cat gs://b/o",
			"gsutil iam get gs://b",
		]) {
			assert.equal(kind(cmd), "read-only", cmd);
		}
	});
	it("mutating verbs", () => {
		for (const cmd of [
			"gcloud config set project x",
			"gcloud projects add-iam-policy-binding p --member=x --role=y",
			"gcloud run deploy svc",
			"gcloud storage cp a gs://b",
			"gcloud compute ssh vm",
			"gcloud compute instances list --flags-file=f.yaml",
			"gcloud secrets versions access latest --secret=s",
			"bq mk ds",
			"bq rm -t ds.t",
			"gsutil cp a gs://b",
			"gsutil mb gs://b",
			"gsutil iam set p.json gs://b",
			"gsutil -o Credentials:x=y ls",
		]) {
			assert.equal(kind(cmd), "mutating", cmd);
		}
	});
	it("extracts --project with a separate value", () => {
		const c = classifyGcpCommand(["gcloud", "--project", "acme-prod", "compute", "instances", "list"]);
		assert.equal(c?.flagProject, "acme-prod");
		assert.equal(c?.kind, "read-only");
	});
});

describe("parser edge cases (fail closed)", () => {
	const config: PermissionsConfig = { allow: ["ls", "echo", "git log", "find"], protectedProjects: [] };
	const prompts = [
		"ls & rm -rf x",
		"ls; rm x",
		"ls | sh",
		"ls\nrm x",
		"ls >> log",
		"ls &> out",
		"ls <(rm x)",
		"(rm x)",
		"eval ls",
		"sh -lc ls",
		"sudo bash -c ls",
		"echo 'unterminated",
		"find . -exec rm {} ;",
		"FOO=1 ls",
		"/bin/rm x",
		"cat <<EOF\nhi\nEOF",
		"",
	];
	for (const cmd of prompts) {
		it(`prompts: ${JSON.stringify(cmd)}`, () => assert.equal(decide(cmd, config).needsApproval, true));
	}
	const allows = ["ls 2>&1", "ls 2>/dev/null", "echo 'a && b; c'", "git log --oneline | ls", "ls\\\n -la"];
	for (const cmd of allows) {
		it(`allows: ${JSON.stringify(cmd)}`, () => assert.equal(decide(cmd, config).needsApproval, false));
	}
	it("dequotes words for matching", () => {
		assert.deepEqual(parseCommand(`git "log" 'a b'`).segments, [["git", "log", "a b"]]);
	});
});

describe("rules", () => {
	it("whole-word prefix", () => {
		assert.equal(ruleMatches("git status", ["git", "status", "-s"]), true);
		assert.equal(ruleMatches("git status", ["git", "statusx"]), false);
		assert.equal(ruleMatches("git  status ", ["git", "status"]), true);
	});
	it("suggests safe rules only", () => {
		assert.deepEqual(suggestRules(["npm", "run", "build"]), ["npm run build", "npm run", "npm"]);
		assert.deepEqual(suggestRules(["git", "commit", "-m", "a b"]), ["git commit", "git"]);
	});
});

describe("config", () => {
	it("malformed JSON -> empty, with error", () => {
		const r = parseConfig("{ nope");
		assert.deepEqual(r.config.allow, []);
		assert.ok(r.errors.length > 0);
	});
	it("one bad rule disables all rules but keeps protected projects", () => {
		const r = parseConfig(JSON.stringify({ allow: ["ls", "ls | sh"], gcp: { protectedProjects: ["p"] } }));
		assert.deepEqual(r.config.allow, []);
		assert.deepEqual(r.config.protectedProjects, ["p"]);
		assert.ok(r.errors.length > 0);
	});
	it("valid config", () => {
		const r = parseConfig(JSON.stringify({ allow: ["git  status"], gcp: { protectedProjects: ["acme-prod"] } }));
		assert.deepEqual(r, { config: { allow: ["git status"], protectedProjects: ["acme-prod"] }, errors: [] });
	});
	it("updateAllowRules creates, preserves other keys, and refuses malformed files", () => {
		const dir = mkdtempSync(join(tmpdir(), "perm-"));
		const path = join(dir, "permissions.json");
		updateAllowRules(path, (a) => [...a, "ls"]);
		assert.deepEqual(JSON.parse(readFileSync(path, "utf8")).allow, ["ls"]);

		writeFileSync(path, JSON.stringify({ allow: ["ls"], gcp: { protectedProjects: ["x"] } }));
		updateAllowRules(path, (a) => [...a, "git status"]);
		const saved = JSON.parse(readFileSync(path, "utf8"));
		assert.deepEqual(saved.allow, ["ls", "git status"]);
		assert.deepEqual(saved.gcp.protectedProjects, ["x"]);

		writeFileSync(path, "{ broken");
		assert.throws(() => updateAllowRules(path, (a) => [...a, "x"]));
		assert.equal(readFileSync(path, "utf8"), "{ broken");
	});
});

describe("local gcloud resolver", () => {
	it("reads active config without network", () => {
		const home = mkdtempSync(join(tmpdir(), "gc-"));
		const dir = join(home, ".config", "gcloud");
		mkdirSync(join(dir, "configurations"), { recursive: true });
		writeFileSync(join(dir, "active_config"), "work\n");
		writeFileSync(join(dir, "configurations", "config_work"), "[core]\nproject = acme-prod\naccount = me@acme.com\n");
		const r = makeLocalGcpResolver({}, home);
		assert.deepEqual(r("gcloud"), { project: "acme-prod", account: "me@acme.com", impersonate: undefined });
		assert.deepEqual(r("gcloud", "../evil"), {});
	});
});

describe("auto mode", () => {
	it("parses /auto arguments", () => {
		assert.equal(nextAutoMode(false, ""), true);
		assert.equal(nextAutoMode(true, undefined), false);
		assert.equal(nextAutoMode(false, " ON "), true);
		assert.equal(nextAutoMode(true, "off"), false);
		assert.equal(nextAutoMode(false, "maybe"), undefined);
	});

	function setup(flag = false) {
		const handlers: Record<string, Function> = {};
		const commands: Record<string, any> = {};
		const statuses: Record<string, string | undefined> = {};
		const pi: any = {
			on: (name: string, h: Function) => (handlers[name] = h),
			registerCommand: (name: string, c: any) => (commands[name] = c),
			registerFlag: () => {},
			getFlag: (name: string) => (name === "auto" ? flag : undefined),
		};
		const ctx: any = {
			mode: "print",
			hasUI: true,
			cwd: tmpdir(),
			ui: {
				setStatus: (k: string, v: string | undefined) => (statuses[k] = v),
				notify: () => {},
				select: async () => undefined,
				confirm: async () => false,
			},
		};
		bashPermissions(pi);
		const call = (command: string) => handlers.tool_call({ toolName: "bash", input: { command } }, ctx);
		return { handlers, commands, statuses, ctx, call };
	}

	const risky = "rm -rf /tmp/definitely-not-allowlisted-xyz && gcloud projects delete prod";

	it("is off by default and still blocks unlisted commands", async () => {
		const { call } = setup();
		const r = await call(risky);
		assert.equal(r?.block, true);
	});

	it("/auto allows everything, /auto off restores checks", async () => {
		const { commands, statuses, ctx, call } = setup();
		await commands.auto.handler("", ctx);
		assert.equal(await call(risky), undefined);
		assert.match(statuses["bash-permissions-auto"] ?? "", /AUTO/);
		await commands.auto.handler("off", ctx);
		assert.equal((await call(risky))?.block, true);
		assert.equal(statuses["bash-permissions-auto"], undefined);
	});

	it("--auto flag turns it on at session start", async () => {
		const { handlers, ctx, call } = setup(true);
		await handlers.session_start({}, ctx);
		assert.equal(await call(risky), undefined);
	});
});

describe("prompt body", () => {
	const config: PermissionsConfig = { allow: [], protectedProjects: [] };

	it("shows the whole command, even when long (the dialog scrolls instead of clipping)", () => {
		const body = Array.from({ length: 80 }, (_, i) => `line${i}`).join("\n");
		const e = decide(`python3 - <<'EOF'\n${body}\nEOF`, config);
		const text = formatPrompt(e);
		for (let i = 0; i < 80; i++) assert.ok(text.includes(`  line${i}\n`), `line${i}`);
		assert.equal(promptChoices(e)[0], CHOICE_ALLOW_ONCE);
	});

	it("explains each segment on its own line", () => {
		const e = decide("ls -la && rm -rf build | wc -l", config);
		const lines = mainScreen(e).body.filter((l) => l.oneLine).map((l) => l.text);
		assert.equal(lines.length, 3);
		assert.match(lines[0], /ls -la — list files and folders/);
		assert.match(lines[1], /rm -rf build — delete files or folders \(recursive, forced\)/);
		assert.match(lines[2], /wc -l — count lines/);
		assert.ok(lines.every((l) => !l.includes("\n")));
	});

	it("every main choice has a one-line hint", () => {
		for (const c of mainScreen(decide("echo hi", config)).choices) assert.ok(c.hint && !c.hint.includes("\n"), c.label);
	});
});

describe("explainSegment", () => {
	const cases: [string, RegExp][] = [
		["unset VIRTUAL_ENV", /remove a shell variable/],
		["git status -s", /version control: show changed files/],
		["git push --force origin main", /upload commits.*forced/],
		["terraform apply -auto-approve", /change real infrastructure.*auto-confirms/],
		["uv sync --locked", /install the locked dependencies/],
		["sudo rm -rf /tmp/x", /^run as root: delete files or folders/],
		["timeout 5 curl https://x", /^run with a time limit: transfer data/],
		["FOO=1 npm test", /run the project's tests \(with FOO set\)/],
		["FOO=1", /set shell variable FOO/],
		["/usr/bin/sed -i s/a/b/ f", /edits files in place/],
		["gcloud compute instances list", /Google Cloud CLI: compute instances list \(read-only\)/],
		["gcloud compute instances delete vm", /may change cloud resources/],
		["frobnicate --now", /"frobnicate": no built-in description/],
	];
	for (const [cmd, re] of cases) {
		it(cmd, () => assert.match(explainSegment(parseCommand(cmd).segments[0]), re));
	}
});

describe("describeRule", () => {
	const tokens = ["unset", "VIRTUAL_ENV"];
	it("exact vs broad", () => {
		assert.match(describeRule("unset VIRTUAL_ENV", tokens), /only this exact command/);
		assert.match(describeRule("unset", tokens), /every "unset" command/);
		assert.match(describeRule("git push", ["git", "push", "origin"]), /every command starting with "git push"/);
	});
});

describe("approval flow (Back navigation)", () => {
	const config: PermissionsConfig = { allow: [], protectedProjects: [] };

	/** Answers screens from a script and records which screen was shown. */
	function scripted(answers: (string | undefined)[]) {
		const shown: string[] = [];
		const ask = async (s: Screen) => {
			shown.push(s.choices.some((c) => c.label === CHOICE_ALLOW_ONCE) ? "main" : `rule:${s.body[2].text.trim()}`);
			assert.ok(answers.length > 0, `unexpected extra screen: ${shown.at(-1)}`);
			return answers.shift();
		};
		return { ask, shown };
	}

	it("Back from the rule picker returns to the main prompt, then Allow once", async () => {
		const { ask, shown } = scripted([CHOICE_ALWAYS, CHOICE_BACK, CHOICE_ALLOW_ONCE]);
		const d = await runApprovalFlow(decide("unset VIRTUAL_ENV", config), ask);
		assert.deepEqual(d, { action: "once" });
		assert.deepEqual(shown, ["main", "rule:unset VIRTUAL_ENV", "main"]);
	});

	it("Escape in the rule picker also goes back", async () => {
		const { ask, shown } = scripted([CHOICE_ALWAYS, undefined, CHOICE_DENY]);
		const d = await runApprovalFlow(decide("unset VIRTUAL_ENV", config), ask);
		assert.equal(d.action, "deny");
		assert.deepEqual(shown, ["main", "rule:unset VIRTUAL_ENV", "main"]);
	});

	it("Back then Always allow again saves the newly picked rule", async () => {
		const { ask } = scripted([CHOICE_ALWAYS, CHOICE_BACK, CHOICE_ALWAYS, "unset"]);
		assert.deepEqual(await runApprovalFlow(decide("unset VIRTUAL_ENV", config), ask), { action: "always", rules: ["unset"] });
	});

	it("with several segments, Back steps to the previous rule and replaces it", async () => {
		const { ask, shown } = scripted([CHOICE_ALWAYS, "ls -la", CHOICE_BACK, "ls", "wc"]);
		const d = await runApprovalFlow(decide("ls -la | wc -l", config), ask);
		assert.deepEqual(d, { action: "always", rules: ["ls", "wc"] });
		assert.deepEqual(shown, ["main", "rule:ls -la", "rule:wc -l", "rule:ls -la", "rule:wc -l"]);
	});

	it("Cancel (deny) in the rule picker denies", async () => {
		const { ask } = scripted([CHOICE_ALWAYS, CHOICE_CANCEL_RULE]);
		const d = await runApprovalFlow(decide("unset VIRTUAL_ENV", config), ask);
		assert.equal(d.action, "deny");
	});

	it("Escape on the main prompt denies", async () => {
		const { ask } = scripted([undefined]);
		assert.equal((await runApprovalFlow(decide("unset VIRTUAL_ENV", config), ask)).action, "deny");
	});

	it("Always allow is ignored when it is not offered", async () => {
		const { ask } = scripted([CHOICE_ALWAYS]);
		const e = decide("echo $(whoami)", config);
		assert.equal(e.allowAlways, false);
		assert.equal((await runApprovalFlow(e, ask)).action, "deny");
	});
});

describe("scroll layout", () => {
	it("viewport leaves room for chrome and never goes below 3 rows", () => {
		assert.equal(viewportRows(40, 3), 40 - 4 - 9);
		assert.equal(viewportRows(10, 3), 3);
	});

	it("clampScroll keeps the window inside the content", () => {
		assert.equal(clampScroll(-5, 100, 10), 0);
		assert.equal(clampScroll(500, 100, 10), 90);
		assert.equal(clampScroll(5, 4, 10), 0);
	});
});
