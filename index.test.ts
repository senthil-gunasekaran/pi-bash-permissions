// Run: node --test --experimental-strip-types index.test.ts   (Node >= 22.6; flag optional on >= 23.6)
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import bashPermissions, {
	CHOICE_ALWAYS,
	CHOICE_VIEW_FULL,
	PREVIEW_MAX_LINES,
	classifyGcpCommand,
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

describe("prompt preview", () => {
	const config: PermissionsConfig = { allow: [], protectedProjects: [] };

	it("short command: shown in full, no View full option", () => {
		const e = decide("echo hi", config);
		assert.match(formatPrompt(e), /echo hi/);
		assert.ok(!promptChoices(e).includes(CHOICE_VIEW_FULL));
	});

	it("long command: preview is capped and View full is offered", () => {
		const body = Array.from({ length: 80 }, (_, i) => `line${i}`).join("\n");
		const e = decide(`python3 - <<'EOF'\n${body}\nEOF`, config);
		const text = formatPrompt(e);
		const shown = text.split("\n").filter((l) => /^  line\d+$/.test(l));
		assert.ok(shown.length < PREVIEW_MAX_LINES, `showed ${shown.length} lines`);
		assert.match(text, /more lines/);
		assert.match(text, /EOF/); // tail is visible
		assert.ok(promptChoices(e).includes(CHOICE_VIEW_FULL));
		assert.equal(promptChoices(e)[0], "Allow once");
	});

	it("very wide single line is clipped", () => {
		const e = decide(`echo ${"x".repeat(500)}`, config);
		assert.ok(formatPrompt(e).split("\n").every((l) => l.length < 200));
		assert.ok(promptChoices(e).includes(CHOICE_VIEW_FULL));
	});
});
