/**
 * bash-permissions — ask before the agent runs any shell command.
 *
 * - Every `bash` tool call is checked before it runs. `write` and `edit` are not gated.
 * - A command runs with no prompt only if every segment matches the allowlist and no segment
 *   is a GCP command that needs approval (mutating, unknown verb, protected or unknown project).
 * - Anything we cannot parse with confidence needs approval (fail closed).
 *
 * The parser, matcher and GCP classifier at the top of this file are pure (no Pi imports at
 * runtime) so they can be tested with plain `node --test`.
 */
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

export interface PermissionsConfig {
	allow: string[];
	protectedProjects: string[];
}

export type GcpTool = "gcloud" | "bq" | "gsutil";
export type GcpKind = "read-only" | "mutating";

export interface GcpClassification {
	tool: GcpTool;
	kind: GcpKind;
	/** The action verb, or a marker such as "(unknown)" / "(wrapped)". */
	verb: string;
	reason?: string;
	/** undefined = flag absent; "" = flag present but value missing. */
	flagProject?: string;
	flagAccount?: string;
	flagImpersonate?: string;
	flagConfiguration?: string;
	/** True when something (env var, flags file, config dir) makes the project unknowable. */
	projectUnresolvable?: boolean;
}

export interface GcpDefaults {
	project?: string;
	account?: string;
	impersonate?: string;
}

export type GcpDefaultsResolver = (tool: GcpTool, configuration?: string) => GcpDefaults;

export interface GcpTarget extends GcpClassification {
	segment: string;
	project: string;
	account: string;
	protected: boolean;
}

export interface Evaluation {
	command: string;
	needsApproval: boolean;
	/** True only when adding allowlist rules would let this exact command run unprompted. */
	allowAlways: boolean;
	reasons: string[];
	unmatchedSegments: string[][];
	gcp: GcpTarget[];
}

export interface ParsedCommand {
	segments: string[][];
	hazards: string[];
}

export const UNKNOWN = "unknown";

// ─────────────────────────────────────────────────────────────────────────────
// Shell parsing
// ─────────────────────────────────────────────────────────────────────────────

const HAZARD_SUBSTITUTION = "command substitution ($(...) or backticks)";
const HAZARD_REDIRECT = "output redirection (> or >>)";

/** Chars that end an unquoted redirect target. Quotes/$/backslash make the target unknowable. */
const REDIRECT_STOP = /[\s;&|<>()]/;
const REDIRECT_UNSAFE = /['"\\`$]/;

/**
 * Split a command into segments of dequoted words, and collect constructs that always need
 * approval. Splits on &&, ||, ;, |, |&, & and newlines, outside quotes.
 */
export function parseCommand(input: string): ParsedCommand {
	const hazards = new Set<string>();
	const segments: string[][] = [];
	let tokens: string[] = [];
	let word = "";
	let inWord = false;
	let wordQuoted = false;

	const endWord = () => {
		if (inWord) tokens.push(word);
		word = "";
		inWord = false;
		wordQuoted = false;
	};
	const endSegment = () => {
		endWord();
		if (tokens.length > 0) segments.push(tokens);
		tokens = [];
	};
	/** "2>" — bare digits right before a redirect operator are the fd, not a word. */
	const dropFdPrefix = () => {
		if (inWord && !wordQuoted && /^\d+$/.test(word)) {
			word = "";
			inWord = false;
		} else {
			endWord();
		}
	};
	/** Reads a redirect target starting at j. Returns [target, nextIndex, safeToInspect]. */
	const readTarget = (start: number): [string, number, boolean] => {
		let j = start;
		while (input[j] === " " || input[j] === "\t") j++;
		let target = "";
		while (j < input.length && !REDIRECT_STOP.test(input[j]) && !REDIRECT_UNSAFE.test(input[j])) {
			target += input[j];
			j++;
		}
		const unsafe = j < input.length && REDIRECT_UNSAFE.test(input[j]);
		return [target, j, !unsafe && target !== ""];
	};
	const handleOutputRedirect = (afterOp: number, allowFdDup: boolean): number => {
		const [target, next, inspectable] = readTarget(afterOp);
		const harmless = inspectable && (allowFdDup ? /^(\d+|-)$/.test(target) : target === "/dev/null");
		if (!harmless) hazards.add(HAZARD_REDIRECT);
		return next;
	};

	// Checked on the raw string, so it also triggers inside quotes. Over-matching is fine here.
	if (/\$\(|`/.test(input)) hazards.add(HAZARD_SUBSTITUTION);

	let i = 0;
	const n = input.length;
	while (i < n) {
		const c = input[i];

		if (c === "\\") {
			if (i + 1 >= n) {
				hazards.add("trailing backslash");
				i++;
				continue;
			}
			if (input[i + 1] === "\n") {
				i += 2; // line continuation
				continue;
			}
			word += input[i + 1];
			inWord = true;
			wordQuoted = true;
			i += 2;
			continue;
		}

		if (c === "'") {
			const end = input.indexOf("'", i + 1);
			if (end === -1) {
				hazards.add("unterminated quote");
				break;
			}
			word += input.slice(i + 1, end);
			inWord = true;
			wordQuoted = true;
			i = end + 1;
			continue;
		}

		if (c === '"') {
			let j = i + 1;
			let closed = false;
			while (j < n) {
				const d = input[j];
				if (d === "\\" && j + 1 < n) {
					const e = input[j + 1];
					if (e === "\n") {
						j += 2;
						continue;
					}
					if ('"\\$`'.includes(e)) {
						word += e;
						j += 2;
						continue;
					}
					word += d;
					j++;
					continue;
				}
				if (d === '"') {
					closed = true;
					break;
				}
				word += d;
				j++;
			}
			if (!closed) {
				hazards.add("unterminated quote");
				break;
			}
			inWord = true;
			wordQuoted = true;
			i = j + 1;
			continue;
		}

		if (c === " " || c === "\t" || c === "\r") {
			endWord();
			i++;
			continue;
		}

		if (c === "\n" || c === ";") {
			endSegment();
			i++;
			continue;
		}

		if (c === "|") {
			endSegment();
			i += input[i + 1] === "|" || input[i + 1] === "&" ? 2 : 1;
			continue;
		}

		if (c === "&") {
			if (input[i + 1] === ">") {
				// &> file  /  &>> file
				endWord();
				const after = input[i + 2] === ">" ? i + 3 : i + 2;
				i = handleOutputRedirect(after, false);
				continue;
			}
			// && or background & — both start a new command.
			endSegment();
			i += input[i + 1] === "&" ? 2 : 1;
			continue;
		}

		if (c === ">") {
			dropFdPrefix();
			const next = input[i + 1];
			if (next === ">" || next === "|") i = handleOutputRedirect(i + 2, false);
			else if (next === "&") i = handleOutputRedirect(i + 2, true);
			else i = handleOutputRedirect(i + 1, false);
			continue;
		}

		if (c === "<") {
			const next = input[i + 1];
			if (next === "<") {
				hazards.add("here-document or here-string (<<)");
				endWord();
				i += 2;
				continue;
			}
			if (next === ">") {
				hazards.add(HAZARD_REDIRECT); // <> opens the file for writing
				endWord();
				i += 2;
				continue;
			}
			if (next === "(") {
				hazards.add("process substitution <(...)");
				endWord();
				i += 1;
				continue;
			}
			// Plain input redirection only reads a file; drop the operator and its target.
			dropFdPrefix();
			const [, after] = readTarget(next === "&" ? i + 2 : i + 1);
			i = after;
			continue;
		}

		if (c === "(" || c === ")") {
			hazards.add("subshell or grouping parentheses");
			endSegment();
			i++;
			continue;
		}

		word += c;
		inWord = true;
		i++;
	}
	endSegment();
	return { segments, hazards: [...hazards] };
}

// ─────────────────────────────────────────────────────────────────────────────
// Segment-level hazards (eval, sh -c, find -exec, ...)
// ─────────────────────────────────────────────────────────────────────────────

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "busybox"]);
const EVAL_LIKE = new Set(["eval", "exec", "source", "."]);
/** Commands whose job is to run another command. */
const WRAPPERS = new Set([
	"sudo", "doas", "su", "runuser", "env", "nohup", "time", "command", "builtin", "nice", "ionice",
	"timeout", "xargs", "exec", "watch", "stdbuf", "caffeinate", "unbuffer", "chroot", "setsid",
	"strace", "ltrace", "flock", "parallel",
]);
const FIND_EXEC_FLAGS = new Set(["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"]);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

export function commandName(token: string): string {
	const slash = token.lastIndexOf("/");
	return slash === -1 ? token : token.slice(slash + 1);
}

function firstCommandIndex(tokens: string[]): number {
	let i = 0;
	while (i < tokens.length && ASSIGNMENT.test(tokens[i])) i++;
	return i;
}

const isDashC = (t: string) => /^-[A-Za-z]*c[A-Za-z]*$/.test(t) || t === "--command";

export function segmentHazards(tokens: string[]): string[] {
	const hazards: string[] = [];
	const first = firstCommandIndex(tokens);
	if (first >= tokens.length) return hazards;
	const cmd = commandName(tokens[first]);

	if (EVAL_LIKE.has(cmd)) hazards.push(`${cmd} runs arbitrary code`);
	if (WRAPPERS.has(cmd) && tokens.slice(first + 1).some((t) => EVAL_LIKE.has(t) && t !== ".")) {
		hazards.push("wrapped eval/exec/source");
	}
	for (let k = first; k < tokens.length; k++) {
		if (SHELLS.has(commandName(tokens[k])) && tokens.slice(k + 1).some(isDashC)) {
			hazards.push(`${commandName(tokens[k])} -c runs an inline script`);
			break;
		}
	}
	if (cmd === "find" && tokens.some((t) => FIND_EXEC_FLAGS.has(t))) {
		hazards.push("find with -exec/-delete/-fprint runs or writes");
	}
	return hazards;
}

// ─────────────────────────────────────────────────────────────────────────────
// Allowlist matching
// ─────────────────────────────────────────────────────────────────────────────

const RULE_FORBIDDEN = /[;&|<>()$`\\'"\n]/;

export function normalizeWhitespace(s: string): string {
	return s.trim().replace(/\s+/g, " ");
}

/** Returns an error message, or undefined if the rule is acceptable. */
export function validateRule(rule: string): string | undefined {
	const r = normalizeWhitespace(rule);
	if (r === "") return "empty rule";
	if (RULE_FORBIDDEN.test(r)) return `rule contains shell metacharacters: ${JSON.stringify(rule)}`;
	return undefined;
}

/** Whole-word prefix match: rule "git status" matches ["git","status","-s"], not ["git","statusx"]. */
export function ruleMatches(rule: string, tokens: string[]): boolean {
	const ruleTokens = normalizeWhitespace(rule).split(" ");
	if (ruleTokens[0] === "" || ruleTokens.length > tokens.length) return false;
	return ruleTokens.every((t, idx) => t === tokens[idx]);
}

export function findMatchingRule(tokens: string[], rules: string[]): string | undefined {
	return rules.find((r) => ruleMatches(r, tokens));
}

/** Candidate rules offered for "Always allow", most specific first. */
export function suggestRules(tokens: string[]): string[] {
	const safe = (t: string) => t !== "" && !/\s/.test(t) && !RULE_FORBIDDEN.test(t);
	const out: string[] = [];
	const add = (parts: string[]) => {
		if (parts.length > 0 && parts.every(safe)) {
			const r = parts.join(" ");
			if (!out.includes(r)) out.push(r);
		}
	};
	add(tokens);
	if (tokens.length > 2 && !tokens[1].startsWith("-")) add(tokens.slice(0, 2));
	if (tokens.length > 1) add(tokens.slice(0, 1));
	return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// GCP classification
// ─────────────────────────────────────────────────────────────────────────────

const GCP_TOOLS = new Set<string>(["gcloud", "bq", "gsutil"]);
export const READ_ONLY_VERBS = new Set(["list", "describe", "get", "get-iam-policy", "get-value", "show", "ls", "head", "cat"]);

/**
 * Verb roots treated as mutating wherever they appear as a word (also "root-..." forms).
 * "run" is deliberately absent: it is the Cloud Run command group (`gcloud run services list`).
 */
const MUTATING_ROOTS = [
	"create", "delete", "update", "patch", "set", "add", "remove", "deploy", "undelete", "enable",
	"disable", "start", "stop", "reset", "resize", "restart", "suspend", "resume", "reboot", "recreate",
	"import", "export", "ssh", "scp", "connect", "copy", "move", "rename", "attach", "detach", "apply",
	"execute", "exec", "submit", "cancel", "rollback", "promote", "migrate", "restore", "backup", "clone",
	"failover", "switchover", "upgrade", "install", "uninstall", "grant", "revoke", "login", "logout",
	"activate", "configure", "init", "query", "load", "insert", "truncate", "cp", "mv", "rm", "mb", "rb",
	"rsync", "sign", "encrypt", "decrypt", "reencrypt", "invoke", "call", "publish", "pull", "ack",
	"acknowledge", "seek", "purge", "abandon", "clear", "unset", "mk", "mkdef", "partition", "extract",
	"print-access-token", "print-identity-token", "tag", "untag", "wait",
];
const MUTATING_RE = new RegExp(`^(${MUTATING_ROOTS.map((r) => r.replace(/-/g, "\\-")).join("|")})(-|$)`);

export function isMutatingVerb(word: string): boolean {
	return MUTATING_RE.test(word);
}

function isGcpTool(name: string): name is GcpTool {
	return GCP_TOOLS.has(name);
}

interface Positional {
	value: string;
	/** Directly follows a `--flag` with no `=`, so it might be that flag's value. */
	maybeFlagValue: boolean;
}

interface ParsedArgs {
	positionals: Positional[];
	/** Value for "=" form or following token; "" if present without a value; undefined if absent. */
	get(flag: string): string | undefined;
	has(flag: string): boolean;
}

function parseArgs(args: string[]): ParsedArgs {
	const flags = new Map<string, string | undefined>();
	const positionals: Positional[] = [];
	let pending: string | undefined;
	let rest = false;
	for (const t of args) {
		if (rest) {
			positionals.push({ value: t, maybeFlagValue: false });
			continue;
		}
		if (t === "--") {
			rest = true;
			pending = undefined;
			continue;
		}
		if (t.startsWith("-") && t.length > 1) {
			const eq = t.indexOf("=");
			if (t.startsWith("--") && eq > 0) {
				flags.set(t.slice(0, eq), t.slice(eq + 1));
				pending = undefined;
			} else {
				if (!flags.has(t)) flags.set(t, undefined);
				pending = t;
			}
			continue;
		}
		positionals.push({ value: t, maybeFlagValue: pending !== undefined });
		if (pending !== undefined && flags.get(pending) === undefined) flags.set(pending, t);
		pending = undefined;
	}
	return {
		positionals,
		has: (f) => flags.has(f),
		get: (f) => (flags.has(f) ? (flags.get(f) ?? "") : undefined),
	};
}

function mutating(tool: GcpTool, verb: string, reason: string, extra: Partial<GcpClassification> = {}): GcpClassification {
	return { tool, kind: "mutating", verb, reason, ...extra };
}

function classifyGcloud(args: string[]): GcpClassification {
	const p = parseArgs(args);
	const flags: Partial<GcpClassification> = {
		flagProject: p.get("--project"),
		flagAccount: p.get("--account"),
		flagImpersonate: p.get("--impersonate-service-account"),
		flagConfiguration: p.get("--configuration"),
	};
	if (p.has("--flags-file")) {
		return mutating("gcloud", "(--flags-file)", "a flags file can change the verb and target", {
			...flags,
			projectUnresolvable: true,
		});
	}
	const mut = p.positionals.find((w) => isMutatingVerb(w.value));
	if (mut) return mutating("gcloud", mut.value, "mutating verb", flags);
	const ro = p.positionals.find((w) => !w.maybeFlagValue && READ_ONLY_VERBS.has(w.value));
	if (ro) return { tool: "gcloud", kind: "read-only", verb: ro.value, ...flags };
	return mutating("gcloud", "(unknown)", "unrecognised verb", flags);
}

function classifyBq(args: string[]): GcpClassification {
	const p = parseArgs(args);
	const flags: Partial<GcpClassification> = { flagProject: p.get("--project_id") };
	if (p.has("--flagfile") || p.has("--bigqueryrc") || p.has("--apilog")) {
		return mutating("bq", "(config flag)", "flag file / rc file / apilog can change behaviour", {
			...flags,
			projectUnresolvable: true,
		});
	}
	const cmd = p.positionals.find((w) => !w.maybeFlagValue);
	if (!cmd) return mutating("bq", "(unknown)", "no command found", flags);
	if (cmd.value === "query") return mutating("bq", "query", "bq query can run DML and incurs cost", flags);
	const mut = p.positionals.find((w) => isMutatingVerb(w.value));
	if (mut) return mutating("bq", mut.value, "mutating verb", flags);
	if (READ_ONLY_VERBS.has(cmd.value)) return { tool: "bq", kind: "read-only", verb: cmd.value, ...flags };
	return mutating("bq", cmd.value, "unrecognised verb", flags);
}

/** gsutil sub-commands whose second word is get/set/ch/... */
const GSUTIL_GET_GROUPS = new Set([
	"iam", "acl", "defacl", "cors", "label", "lifecycle", "logging", "notification", "retention",
	"versioning", "web", "kms", "ubla", "pap", "rpo", "autoclass", "defstorageclass", "requesterpays",
	"bucketpolicyonly",
]);
const GSUTIL_VALUE_OPTS = new Set(["-h", "-u", "-i"]);

function classifyGsutil(args: string[]): GcpClassification {
	const extra: Partial<GcpClassification> = {};
	let i = 0;
	while (i < args.length && args[i].startsWith("-")) {
		const t = args[i];
		if (t.startsWith("-o")) {
			return mutating("gsutil", "(-o)", "-o overrides boto config (credentials/project)", { projectUnresolvable: true });
		}
		if (GSUTIL_VALUE_OPTS.has(t)) {
			const v = args[i + 1] ?? "";
			if (t === "-u") extra.flagProject = v;
			if (t === "-i") extra.flagImpersonate = v;
			i += 2;
			continue;
		}
		i++;
	}
	const cmd = args[i];
	const rest = args.slice(i + 1);
	const pIdx = rest.indexOf("-p");
	if (pIdx !== -1) extra.flagProject = rest[pIdx + 1] ?? "";
	if (!cmd) return mutating("gsutil", "(unknown)", "no command found", extra);
	if (cmd === "ls" || cmd === "cat") return { tool: "gsutil", kind: "read-only", verb: cmd, ...extra };
	if (GSUTIL_GET_GROUPS.has(cmd)) {
		const sub = rest.find((t) => !t.startsWith("-"));
		if (sub === "get") return { tool: "gsutil", kind: "read-only", verb: `${cmd} get`, ...extra };
		return mutating("gsutil", `${cmd} ${sub ?? ""}`.trim(), "not a get", extra);
	}
	return mutating("gsutil", cmd, "mutating or unrecognised verb", extra);
}

/** Classify a GCP command. tokens[0] must be gcloud/bq/gsutil (optionally with a path). */
export function classifyGcpCommand(tokens: string[]): GcpClassification | undefined {
	if (tokens.length === 0) return undefined;
	const tool = commandName(tokens[0]);
	if (!isGcpTool(tool)) return undefined;
	const args = tokens.slice(1);
	if (tool === "gcloud") return classifyGcloud(args);
	if (tool === "bq") return classifyBq(args);
	return classifyGsutil(args);
}

/** Find the GCP tool in a segment, directly or behind env assignments / wrappers like sudo. */
export function locateGcp(tokens: string[]): { index: number; tool: GcpTool; wrapped: boolean } | undefined {
	const first = firstCommandIndex(tokens);
	if (first >= tokens.length) return undefined;
	const head = commandName(tokens[first]);
	if (isGcpTool(head)) return { index: first, tool: head, wrapped: first > 0 };
	if (WRAPPERS.has(head) || SHELLS.has(head)) {
		for (let j = first + 1; j < tokens.length; j++) {
			const name = commandName(tokens[j]);
			if (isGcpTool(name)) return { index: j, tool: name, wrapped: true };
		}
	}
	return undefined;
}

const ENV_OVERRIDES: Record<string, keyof GcpClassification> = {
	CLOUDSDK_CORE_PROJECT: "flagProject",
	CLOUDSDK_CORE_ACCOUNT: "flagAccount",
	CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT: "flagImpersonate",
	CLOUDSDK_ACTIVE_CONFIG_NAME: "flagConfiguration",
};

function cleanValue(v: string | undefined): string | undefined {
	if (v === undefined) return undefined;
	const t = v.trim();
	if (t === "" || /[\s$`]/.test(t)) return undefined;
	return t;
}

function escapeRegExp(s: string): string {
	return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** True if any token names the project as a whole id, e.g. "acme-prod:ds.t" or "projects/acme-prod/". */
export function mentionsProject(tokens: string[], project: string): boolean {
	const re = new RegExp(`(^|[^A-Za-z0-9-])${escapeRegExp(project)}($|[^A-Za-z0-9-])`, "i");
	return tokens.some((t) => re.test(t));
}

export function analyseGcpSegment(
	tokens: string[],
	protectedProjects: string[],
	resolveDefaults: GcpDefaultsResolver,
): GcpTarget | undefined {
	const loc = locateGcp(tokens);
	if (!loc) return undefined;
	let cls = classifyGcpCommand(tokens.slice(loc.index)) as GcpClassification;

	if (loc.wrapped) {
		cls = { ...cls, kind: "mutating", verb: `${cls.verb} (wrapped)`, reason: "GCP command behind a wrapper or env assignment" };
		for (const t of tokens.slice(0, loc.index)) {
			if (!ASSIGNMENT.test(t)) continue;
			const eq = t.indexOf("=");
			const name = t.slice(0, eq);
			if (name === "CLOUDSDK_CONFIG") cls.projectUnresolvable = true;
			const field = ENV_OVERRIDES[name];
			if (field && (cls as any)[field] === undefined) (cls as any)[field] = t.slice(eq + 1);
		}
	}

	let defaults: GcpDefaults = {};
	try {
		defaults = resolveDefaults(loc.tool, cleanValue(cls.flagConfiguration)) ?? {};
	} catch {
		defaults = {};
	}

	let project: string;
	if (cls.projectUnresolvable) project = UNKNOWN;
	else if (cls.flagProject !== undefined) project = cleanValue(cls.flagProject) ?? UNKNOWN;
	else project = cleanValue(defaults.project) ?? UNKNOWN;

	const impersonate = cleanValue(cls.flagImpersonate) ?? (cls.flagImpersonate === undefined ? cleanValue(defaults.impersonate) : undefined);
	const baseAccount = cleanValue(cls.flagAccount) ?? (cls.flagAccount === undefined ? cleanValue(defaults.account) : undefined);
	const account = impersonate
		? `${impersonate} (impersonated${baseAccount ? ` via ${baseAccount}` : ""})`
		: (baseAccount ?? UNKNOWN);

	const isProtected =
		protectedProjects.some((p) => p.toLowerCase() === project.toLowerCase()) ||
		protectedProjects.some((p) => mentionsProject(tokens, p));

	return { ...cls, segment: tokens.join(" "), project, account, protected: isProtected };
}

// ─────────────────────────────────────────────────────────────────────────────
// Evaluation
// ─────────────────────────────────────────────────────────────────────────────

export function evaluateCommand(
	command: string,
	config: PermissionsConfig,
	resolveDefaults: GcpDefaultsResolver = () => ({}),
): Evaluation {
	const reasons: string[] = [];
	const unmatched: string[][] = [];
	const gcp: GcpTarget[] = [];
	// Becomes false when no allowlist rule could ever make this command run unprompted.
	let ruleCanFix = true;

	const parsed = parseCommand(command);
	for (const h of parsed.hazards) {
		reasons.push(h);
		ruleCanFix = false;
	}
	if (parsed.segments.length === 0) {
		reasons.push("empty or unparseable command");
		ruleCanFix = false;
	}

	for (const tokens of parsed.segments) {
		const text = tokens.join(" ");
		for (const h of segmentHazards(tokens)) {
			reasons.push(`${h}: ${text}`);
			ruleCanFix = false;
		}
		if (!findMatchingRule(tokens, config.allow)) {
			reasons.push(`not in allowlist: ${text}`);
			unmatched.push(tokens);
		}
		const target = analyseGcpSegment(tokens, config.protectedProjects, resolveDefaults);
		if (!target) continue;
		gcp.push(target);
		if (target.kind === "mutating") {
			reasons.push(`mutating GCP command (${target.verb}): ${text}`);
			ruleCanFix = false;
		}
		if (target.protected) {
			reasons.push(`targets a protected project: ${text}`);
			ruleCanFix = false;
		}
		if (target.project === UNKNOWN) {
			reasons.push(`GCP target project could not be determined: ${text}`);
			ruleCanFix = false;
		}
	}

	const needsApproval = reasons.length > 0;
	return {
		command,
		needsApproval,
		allowAlways: needsApproval && ruleCanFix && unmatched.length > 0,
		reasons,
		unmatchedSegments: unmatched,
		gcp,
	};
}

// ─────────────────────────────────────────────────────────────────────────────
// Prompt formatting
// ─────────────────────────────────────────────────────────────────────────────

export const CHOICE_ALLOW_ONCE = "Allow once";
export const CHOICE_ALWAYS = "Always allow";
export const CHOICE_DENY = "Deny";

export const CHOICE_VIEW_FULL = "View full command";

/** Max command lines shown in the prompt, so the choices stay on screen. */
export const PREVIEW_MAX_LINES = 12;
/** Max characters per shown command line. */
export const PREVIEW_MAX_WIDTH = 160;
/** Max approval reasons listed before collapsing. */
const PREVIEW_MAX_REASONS = 6;

export function isCommandTruncated(command: string): boolean {
	const lines = command.split("\n");
	return lines.length > PREVIEW_MAX_LINES || lines.some((l) => l.length > PREVIEW_MAX_WIDTH);
}

export function promptChoices(e: Evaluation): string[] {
	const base = e.allowAlways ? [CHOICE_ALLOW_ONCE, CHOICE_ALWAYS, CHOICE_DENY] : [CHOICE_ALLOW_ONCE, CHOICE_DENY];
	return isCommandTruncated(e.command) ? [...base, CHOICE_VIEW_FULL] : base;
}

function previewCommand(command: string): string[] {
	const all = command.split("\n");
	const clip = (l: string) => (l.length > PREVIEW_MAX_WIDTH ? `${l.slice(0, PREVIEW_MAX_WIDTH)} …` : l);
	if (all.length <= PREVIEW_MAX_LINES) return all.map(clip);
	const head = all.slice(0, PREVIEW_MAX_LINES - 3).map(clip);
	const tail = all.slice(-2).map(clip);
	return [...head, `… (${all.length - head.length - tail.length} more lines — choose "${CHOICE_VIEW_FULL}") …`, ...tail];
}

export function formatPrompt(e: Evaluation): string {
	const lines: string[] = ["🔐 The agent wants to run a shell command:", ""];
	for (const l of previewCommand(e.command)) lines.push(`  ${l}`);
	lines.push("", "Approval needed because:");
	const reasons = e.reasons.slice(0, PREVIEW_MAX_REASONS);
	for (const r of reasons) lines.push(`  • ${r.length > PREVIEW_MAX_WIDTH ? `${r.slice(0, PREVIEW_MAX_WIDTH)} …` : r}`);
	if (e.reasons.length > reasons.length) lines.push(`  • … and ${e.reasons.length - reasons.length} more`);
	if (e.gcp.length > 0) {
		lines.push("", "GCP:");
		for (const t of e.gcp) {
			if (t.protected) lines.push(`  ⚠️  WARNING: targets PROTECTED project "${t.project}"`);
			lines.push(`  ${t.tool} ${t.verb} — ${t.kind}`);
			lines.push(`    project: ${t.project}`);
			lines.push(`    account: ${t.account}`);
		}
	}
	if (!e.allowAlways) lines.push("", '("Always allow" not offered: an allowlist rule would not change this decision.)');
	lines.push("");
	return lines.join("\n");
}

// ─────────────────────────────────────────────────────────────────────────────
// Config files (I/O)
// ─────────────────────────────────────────────────────────────────────────────

export function emptyConfig(): PermissionsConfig {
	return { allow: [], protectedProjects: [] };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

const dedupe = (xs: string[]) => [...new Set(xs)];

/**
 * Parse a permissions file. Any error disables *all* allow rules from that file (never "allow all"),
 * while still keeping any protected projects we could read, since those only add restrictions.
 */
export function parseConfig(text: string): { config: PermissionsConfig; errors: string[] } {
	let raw: unknown;
	try {
		raw = JSON.parse(text);
	} catch (err) {
		return { config: emptyConfig(), errors: [`invalid JSON: ${(err as Error).message}`] };
	}
	if (!isPlainObject(raw)) return { config: emptyConfig(), errors: ["top level must be a JSON object"] };

	const errors: string[] = [];
	const protectedProjects: string[] = [];
	if (raw.gcp !== undefined) {
		if (!isPlainObject(raw.gcp)) errors.push('"gcp" must be an object');
		else if (raw.gcp.protectedProjects !== undefined) {
			if (!Array.isArray(raw.gcp.protectedProjects)) errors.push('"gcp.protectedProjects" must be an array');
			else {
				for (const p of raw.gcp.protectedProjects) {
					if (typeof p === "string" && p.trim() !== "") protectedProjects.push(p.trim());
					else errors.push(`invalid protected project: ${JSON.stringify(p)}`);
				}
			}
		}
	}

	const allow: string[] = [];
	if (raw.allow !== undefined) {
		if (!Array.isArray(raw.allow)) errors.push('"allow" must be an array of strings');
		else {
			for (const r of raw.allow) {
				if (typeof r !== "string") {
					errors.push(`invalid rule: ${JSON.stringify(r)}`);
					continue;
				}
				const err = validateRule(r);
				if (err) errors.push(err);
				else allow.push(normalizeWhitespace(r));
			}
		}
	}

	return {
		config: { allow: errors.length > 0 ? [] : dedupe(allow), protectedProjects: dedupe(protectedProjects) },
		errors,
	};
}

export interface LoadedConfig {
	config: PermissionsConfig;
	errors: string[];
	exists: boolean;
	rawText?: string;
}

export function loadConfigFile(path: string): LoadedConfig {
	if (!existsSync(path)) return { config: emptyConfig(), errors: [], exists: false };
	let text: string;
	try {
		text = readFileSync(path, "utf8");
	} catch (err) {
		return { config: emptyConfig(), errors: [`cannot read: ${(err as Error).message}`], exists: true };
	}
	return { ...parseConfig(text), exists: true, rawText: text };
}

function writeJsonAtomic(path: string, data: unknown): void {
	mkdirSync(dirname(path), { recursive: true });
	const tmp = `${path}.${process.pid}.tmp`;
	writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
	renameSync(tmp, path);
}

/** Change the global allow list. Refuses to touch a malformed file rather than overwrite it. */
export function updateAllowRules(path: string, change: (allow: string[]) => string[]): string[] {
	const loaded = loadConfigFile(path);
	if (loaded.errors.length > 0) {
		throw new Error(`refusing to modify ${path} because it is malformed: ${loaded.errors.join("; ")}`);
	}
	const raw: Record<string, unknown> = loaded.rawText ? JSON.parse(loaded.rawText) : { gcp: { protectedProjects: [] } };
	const next = dedupe(change([...loaded.config.allow]).map(normalizeWhitespace));
	for (const r of next) {
		const err = validateRule(r);
		if (err) throw new Error(err);
	}
	raw.allow = next;
	writeJsonAtomic(path, raw);
	return next;
}

// ─────────────────────────────────────────────────────────────────────────────
// Local gcloud config (no network, no subprocess)
// ─────────────────────────────────────────────────────────────────────────────

function readTrimmed(path: string): string | undefined {
	try {
		return readFileSync(path, "utf8").trim() || undefined;
	} catch {
		return undefined;
	}
}

export function parseIni(text: string): Record<string, Record<string, string>> {
	const out: Record<string, Record<string, string>> = {};
	let section = "";
	for (const rawLine of text.split(/\r?\n/)) {
		const line = rawLine.trim();
		if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
		const sec = line.match(/^\[(.+)\]$/);
		if (sec) {
			section = sec[1].trim();
			continue;
		}
		const eq = line.indexOf("=");
		if (eq === -1) continue;
		(out[section] ??= {})[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
	}
	return out;
}

function bigqueryRcProject(path: string): string | undefined {
	const text = readTrimmed(path);
	if (!text) return undefined;
	for (const line of text.split(/\r?\n/)) {
		const m = line.trim().match(/^(?:--)?project_id\s*=\s*(\S+)$/);
		if (m) return m[1];
	}
	return undefined;
}

export function makeLocalGcpResolver(env: NodeJS.ProcessEnv = process.env, home: string = homedir()): GcpDefaultsResolver {
	return (tool, configuration) => {
		const dir =
			env.CLOUDSDK_CONFIG ||
			(process.platform === "win32" && env.APPDATA ? join(env.APPDATA, "gcloud") : join(home, ".config", "gcloud"));
		const name = configuration || env.CLOUDSDK_ACTIVE_CONFIG_NAME || readTrimmed(join(dir, "active_config")) || "default";
		// The name becomes part of a path; reject anything that could escape the directory.
		if (!/^[A-Za-z0-9_-]+$/.test(name)) return {};
		const ini = parseIni(readTrimmed(join(dir, "configurations", `config_${name}`)) ?? "");

		let project = env.CLOUDSDK_CORE_PROJECT || ini.core?.project;
		if (tool === "bq") project = bigqueryRcProject(env.BIGQUERYRC || join(home, ".bigqueryrc")) || project;
		return {
			project,
			account: env.CLOUDSDK_CORE_ACCOUNT || ini.core?.account,
			impersonate: env.CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT || ini.auth?.impersonate_service_account,
		};
	};
}

// ─────────────────────────────────────────────────────────────────────────────
// Pi extension
// ─────────────────────────────────────────────────────────────────────────────

const AGENT_DIR = join(homedir(), ".pi", "agent");
export const GLOBAL_CONFIG_PATH = join(AGENT_DIR, "permissions.json");
const PROJECT_TRUST_PATH = join(AGENT_DIR, "permissions-trusted-projects.json");
// Hardcoded rather than CONFIG_DIR_NAME so this file has no runtime Pi import (keeps tests standalone).
const PROJECT_CONFIG_REL = join(".pi", "permissions.json");

type ProjectState = "none" | "approved" | "pending" | "project-untrusted" | "malformed";

interface Effective {
	config: PermissionsConfig;
	warnings: string[];
	projectState: ProjectState;
	projectPath: string;
	projectRules: string[];
	projectHash?: string;
}

function sha256(text: string): string {
	return createHash("sha256").update(text).digest("hex");
}

function loadProjectApprovals(): Record<string, string> {
	try {
		const raw = JSON.parse(readFileSync(PROJECT_TRUST_PATH, "utf8"));
		return isPlainObject(raw) ? (raw as Record<string, string>) : {};
	} catch {
		return {}; // missing or broken → nothing approved
	}
}

function approveProjectFile(path: string, hash: string): void {
	const approvals = loadProjectApprovals();
	approvals[path] = hash;
	writeJsonAtomic(PROJECT_TRUST_PATH, approvals);
}

function loadEffectiveConfig(ctx: ExtensionContext): Effective {
	const global = loadConfigFile(GLOBAL_CONFIG_PATH);
	const warnings = global.errors.map((e) => `${GLOBAL_CONFIG_PATH}: ${e}. All allow rules are disabled until this is fixed.`);
	const config: PermissionsConfig = { allow: [...global.config.allow], protectedProjects: [...global.config.protectedProjects] };

	const projectPath = resolve(ctx.cwd, PROJECT_CONFIG_REL);
	const project = loadConfigFile(projectPath);
	let projectState: ProjectState = "none";
	let projectHash: string | undefined;

	if (project.exists) {
		// Protected projects only add restrictions, so they are merged even before approval.
		config.protectedProjects = dedupe([...config.protectedProjects, ...project.config.protectedProjects]);
		if (project.errors.length > 0) {
			projectState = "malformed";
			warnings.push(`${projectPath}: ${project.errors.join("; ")}. Project allow rules ignored.`);
		} else if (!ctx.isProjectTrusted()) {
			projectState = "project-untrusted";
		} else {
			projectHash = sha256(project.rawText ?? "");
			// Approval is pinned to the file contents: any edit requires approving again.
			if (loadProjectApprovals()[projectPath] === projectHash) {
				projectState = "approved";
				config.allow = dedupe([...config.allow, ...project.config.allow]);
			} else {
				projectState = "pending";
			}
		}
	}

	return { config, warnings, projectState, projectPath, projectRules: project.config.allow, projectHash };
}

const shownWarnings = new Set<string>();
function reportWarnings(ctx: ExtensionContext, warnings: string[]): void {
	if (!ctx.hasUI) return;
	for (const w of warnings) {
		if (shownWarnings.has(w)) continue;
		shownWarnings.add(w);
		ctx.ui.notify(`bash-permissions: ${w}`, "warning");
	}
}

async function promptProjectApproval(ctx: ExtensionContext, eff: Effective): Promise<void> {
	if (eff.projectState !== "pending" || !eff.projectHash || ctx.mode !== "tui") return;
	const title = [
		"🔐 This project ships its own bash allowlist:",
		`  ${eff.projectPath}`,
		"",
		"Rules it would add (commands matching these run WITHOUT prompting):",
		...(eff.projectRules.length > 0 ? eff.projectRules.map((r) => `  • ${r}`) : ["  (none)"]),
		"",
		"A cloned repository can ship this file. Only load it if you trust these rules.",
		"",
	].join("\n");
	const choice = await ctx.ui.select(title, ["Ignore project rules", "Load and remember (until the file changes)"]);
	if (choice === "Load and remember (until the file changes)") {
		approveProjectFile(eff.projectPath, eff.projectHash);
		ctx.ui.notify("bash-permissions: project allowlist approved", "info");
	}
}

/** Ask which rule to save for each segment that is not allowlisted. Undefined = user cancelled. */
async function pickRules(ctx: ExtensionContext, segments: string[][]): Promise<string[] | undefined> {
	const picked: string[] = [];
	for (const tokens of segments) {
		const candidates = suggestRules(tokens);
		if (candidates.length === 0) {
			ctx.ui.notify(`bash-permissions: no safe rule can be built for: ${tokens.join(" ")}`, "error");
			return undefined;
		}
		const cancel = "Cancel (deny)";
		const choice = await ctx.ui.select(
			`Rule to add for:\n\n  ${tokens.join(" ")}\n\nA rule allows every command that starts with these words.\n`,
			[...candidates, cancel],
		);
		if (!choice || choice === cancel) return undefined;
		picked.push(choice);
	}
	return picked;
}

type ToolCallResult = { block: true; reason: string } | undefined;

async function gateBash(input: unknown, ctx: ExtensionContext): Promise<ToolCallResult> {
	const command = isPlainObject(input) ? input.command : undefined;
	if (typeof command !== "string") return { block: true, reason: "Blocked: bash call has no command string." };

	const eff = loadEffectiveConfig(ctx);
	reportWarnings(ctx, eff.warnings);
	const resolver = makeLocalGcpResolver();
	const evaluation = evaluateCommand(command, eff.config, resolver);
	if (!evaluation.needsApproval) return undefined;

	// RPC clients are programs that could auto-answer, so only the interactive TUI may approve.
	if (ctx.mode !== "tui" || !ctx.hasUI) {
		return {
			block: true,
			reason:
				`Blocked: this command needs user approval, but Pi is running without an interactive UI (mode: ${ctx.mode}). ` +
				`Reasons: ${evaluation.reasons.join("; ")}. Command: ${command}`,
		};
	}

	let choice: string | undefined;
	for (;;) {
		choice = await ctx.ui.select(formatPrompt(evaluation), promptChoices(evaluation));
		if (choice !== CHOICE_VIEW_FULL) break;
		// Read-only view: edits made here are ignored; the original command is what runs.
		await ctx.ui.editor("Full command (read-only — edits are ignored; close to return to the prompt)", command);
	}

	if (choice === CHOICE_ALLOW_ONCE) return undefined;

	if (choice === CHOICE_ALWAYS && evaluation.allowAlways) {
		const rules = await pickRules(ctx, evaluation.unmatchedSegments);
		if (!rules) return { block: true, reason: `User denied (cancelled rule selection): ${command}` };
		try {
			updateAllowRules(GLOBAL_CONFIG_PATH, (allow) => [...allow, ...rules]);
			ctx.ui.notify(`bash-permissions: added ${rules.map((r) => `"${r}"`).join(", ")} to ${GLOBAL_CONFIG_PATH}`, "info");
		} catch (err) {
			// The user did approve this run, so it still goes ahead once.
			ctx.ui.notify(`bash-permissions: could not save rule: ${(err as Error).message}. Allowing once.`, "error");
		}
		return undefined;
	}

	return { block: true, reason: `User denied: ${command}` };
}

async function permissionsCommand(ctx: ExtensionContext): Promise<void> {
	if (!ctx.hasUI) return;
	const MENU_REMOVE = "Remove a global allowlist rule";
	const MENU_APPROVE = "Review project allowlist";
	const MENU_CLOSE = "Close";

	for (;;) {
		const eff = loadEffectiveConfig(ctx);
		const global = loadConfigFile(GLOBAL_CONFIG_PATH);
		const lines = [
			`🔐 bash permissions — ${GLOBAL_CONFIG_PATH}${global.exists ? "" : " (missing: empty allowlist)"}`,
			"",
			"Global allowlist:",
			...(global.config.allow.length ? global.config.allow.map((r) => `  • ${r}`) : ["  (empty)"]),
		];
		if (eff.projectState !== "none") {
			lines.push("", `Project allowlist (${eff.projectPath}) — ${eff.projectState}:`);
			lines.push(...(eff.projectRules.length ? eff.projectRules.map((r) => `  • ${r}`) : ["  (empty)"]));
		}
		lines.push("", "Protected GCP projects:");
		lines.push(...(eff.config.protectedProjects.length ? eff.config.protectedProjects.map((p) => `  • ${p}`) : ["  (none)"]));
		if (eff.warnings.length) lines.push("", "Warnings:", ...eff.warnings.map((w) => `  ⚠️  ${w}`));
		lines.push("");

		const options = [
			...(global.config.allow.length && !global.errors.length ? [MENU_REMOVE] : []),
			...(eff.projectState === "pending" ? [MENU_APPROVE] : []),
			MENU_CLOSE,
		];
		const choice = await ctx.ui.select(lines.join("\n"), options);
		if (choice === MENU_APPROVE) {
			await promptProjectApproval(ctx, eff);
			continue;
		}
		if (choice !== MENU_REMOVE) return;

		const back = "← Back";
		const rule = await ctx.ui.select("Remove which rule?", [...global.config.allow, back]);
		if (!rule || rule === back) continue;
		if (!(await ctx.ui.confirm("Remove rule?", `"${rule}" will need approval again.`))) continue;
		try {
			updateAllowRules(GLOBAL_CONFIG_PATH, (allow) => allow.filter((r) => r !== rule));
			ctx.ui.notify(`bash-permissions: removed "${rule}"`, "info");
		} catch (err) {
			ctx.ui.notify(`bash-permissions: ${(err as Error).message}`, "error");
		}
	}
}

const AUTO_STATUS_KEY = "bash-permissions-auto";

/** Parse `/auto [on|off]`. No argument toggles. Returns undefined for unknown input. */
export function nextAutoMode(current: boolean, args: string | undefined): boolean | undefined {
	const a = (args ?? "").trim().toLowerCase();
	if (a === "") return !current;
	if (a === "on" || a === "true" || a === "1") return true;
	if (a === "off" || a === "false" || a === "0") return false;
	return undefined;
}

export default function bashPermissions(pi: ExtensionAPI): void {
	// Auto mode: every bash command runs with no checks. In memory only, never persisted,
	// so it always starts off unless `--auto` is passed.
	let autoMode = false;

	const showAutoStatus = (ctx: ExtensionContext): void => {
		if (!ctx.hasUI) return;
		ctx.ui.setStatus(AUTO_STATUS_KEY, autoMode ? "⚠️ AUTO (bash unchecked)" : undefined);
	};

	pi.registerFlag("auto", {
		description: "Start with bash-permissions auto mode on (no bash command is checked)",
		type: "boolean",
		default: false,
	});

	pi.on("session_start", async (_event, ctx) => {
		if (pi.getFlag("auto") === true) autoMode = true;
		showAutoStatus(ctx);
		const eff = loadEffectiveConfig(ctx);
		reportWarnings(ctx, eff.warnings);
		await promptProjectApproval(ctx, eff);
	});

	pi.on("tool_call", async (event, ctx) => {
		if (event.toolName !== "bash") return undefined;
		if (autoMode) return undefined;
		try {
			return await gateBash(event.input, ctx);
		} catch (err) {
			return { block: true, reason: `Blocked: permission check failed (${(err as Error).message}).` };
		}
	});

	pi.registerCommand("permissions", {
		description: "Show the bash allowlist and protected GCP projects; remove rules",
		handler: async (_args, ctx) => {
			await permissionsCommand(ctx);
		},
	});

	pi.registerCommand("auto", {
		description: "Toggle bash-permissions auto mode (no bash checks). Usage: /auto [on|off]",
		handler: async (args, ctx) => {
			const next = nextAutoMode(autoMode, typeof args === "string" ? args : undefined);
			if (next === undefined) {
				if (ctx.hasUI) ctx.ui.notify("bash-permissions: usage: /auto [on|off]", "error");
				return;
			}
			autoMode = next;
			showAutoStatus(ctx);
			if (ctx.hasUI) {
				ctx.ui.notify(
					autoMode
						? "bash-permissions: AUTO MODE ON. Every bash command runs without checks."
						: "bash-permissions: auto mode off. Allowlist checks are back on.",
					autoMode ? "warning" : "info",
				);
			}
		},
	});
}
