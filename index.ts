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
	/** Every parsed segment, in order (used to explain the command). */
	segments: string[][];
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
		segments: parsed.segments,
		unmatchedSegments: unmatched,
		gcp,
	};
}

// ─────────────────────────────────────────────────────────────────────────────
// Command explanations (one line per segment, offline, no Pi imports)
// ─────────────────────────────────────────────────────────────────────────────

/** What a command does, keyed by command name. Short, lowercase, one line. */
const COMMAND_INFO: Record<string, string> = {
	// files & directories
	ls: "list files and folders",
	ll: "list files and folders (long format)",
	cd: "change the current directory",
	pwd: "print the current directory", // pragma: allowlist secret
	cat: "print file contents",
	less: "page through a file",
	more: "page through a file",
	head: "print the first lines of a file",
	tail: "print the last lines of a file",
	wc: "count lines, words and bytes",
	cp: "copy files or folders",
	mv: "move or rename files or folders",
	rm: "delete files or folders",
	rmdir: "delete empty folders",
	mkdir: "create folders",
	touch: "create a file or update its timestamp",
	ln: "create a link to a file",
	chmod: "change file permissions",
	chown: "change file owner",
	find: "search for files by name or attributes",
	fd: "search for files by name",
	tree: "show a folder tree",
	du: "show disk usage of files or folders",
	df: "show free disk space",
	stat: "show file details",
	file: "detect a file's type",
	realpath: "print the absolute path of a file",
	basename: "strip the folder part of a path",
	dirname: "strip the file name from a path",
	readlink: "print where a link points",
	open: "open a file or URL with the default app (macOS)",
	tar: "create or extract tar archives",
	zip: "create zip archives",
	unzip: "extract zip archives",
	gzip: "compress files",
	gunzip: "decompress .gz files",
	rsync: "sync files between folders or machines",
	scp: "copy files to or from a remote machine",
	// text processing
	grep: "search text for a pattern",
	rg: "search text for a pattern (ripgrep)",
	ag: "search text for a pattern",
	sed: "edit text with patterns (can rewrite files with -i)",
	awk: "process text by columns",
	cut: "extract columns from text",
	sort: "sort lines",
	uniq: "remove or count duplicate lines",
	tr: "translate or delete characters",
	diff: "compare files line by line",
	jq: "query or transform JSON",
	yq: "query or transform YAML",
	xxd: "show a hex dump",
	column: "format text into columns",
	tee: "copy input to a file and the screen",
	// shell builtins & helpers
	echo: "print text",
	printf: "print formatted text",
	export: "set an environment variable for later commands",
	unset: "remove a shell variable or function",
	set: "change shell options or variables",
	alias: "define a command shortcut",
	which: "show where a command lives",
	type: "show how a command name is resolved",
	whereis: "locate a command's files",
	true: "do nothing, succeed",
	false: "do nothing, fail",
	test: "check a condition",
	"[": "check a condition",
	sleep: "wait for a number of seconds",
	date: "print the date and time",
	whoami: "print the current user",
	id: "print user and group ids",
	hostname: "print the machine name",
	uname: "print system information",
	env: "print environment variables, or run a command with changed ones",
	printenv: "print environment variables",
	history: "show shell history",
	clear: "clear the terminal",
	read: "read a line of input",
	exit: "exit the shell",
	man: "show a command's manual",
	// processes & system
	ps: "list running processes",
	top: "show live process usage",
	htop: "show live process usage",
	kill: "send a signal to a process (usually stop it)",
	pkill: "stop processes by name",
	killall: "stop processes by name",
	lsof: "list open files and ports",
	sudo: "run a command as root",
	launchctl: "manage macOS services",
	systemctl: "manage system services",
	defaults: "read or write macOS settings",
	// network
	curl: "transfer data from or to a URL",
	wget: "download files from URLs",
	ssh: "open a shell on a remote machine",
	ping: "check that a host is reachable",
	dig: "look up DNS records",
	nslookup: "look up DNS records",
	nc: "open raw network connections",
	// languages & runtimes
	python: "run Python (a script or inline code)",
	python3: "run Python (a script or inline code)",
	node: "run JavaScript with Node.js",
	deno: "run JavaScript/TypeScript with Deno",
	bun: "run JavaScript/TypeScript with Bun",
	ruby: "run Ruby",
	perl: "run Perl",
	java: "run a Java program",
	bash: "run a bash shell or script",
	sh: "run a shell or script",
	zsh: "run a zsh shell or script",
	make: "run build targets from a Makefile",
	// package & project tools
	npm: "Node.js package manager",
	npx: "run a Node.js package's command (may download it)",
	pnpm: "Node.js package manager",
	yarn: "Node.js package manager",
	pip: "Python package installer",
	pip3: "Python package installer",
	pipx: "install and run Python apps",
	uv: "Python project and package manager",
	uvx: "run a Python tool (may download it)",
	poetry: "Python project manager",
	brew: "Homebrew package manager",
	mise: "manage tool versions",
	cargo: "Rust build tool and package manager",
	go: "Go build tool",
	// dev tools
	git: "version control",
	gh: "GitHub CLI",
	docker: "manage containers",
	kubectl: "manage Kubernetes clusters",
	helm: "manage Kubernetes packages",
	terraform: "manage infrastructure as code",
	tofu: "manage infrastructure as code (OpenTofu)",
	gcloud: "Google Cloud CLI",
	bq: "BigQuery CLI",
	gsutil: "Google Cloud Storage CLI",
	aws: "AWS CLI",
	az: "Azure CLI",
	pi: "the pi coding agent",
	"detect-secrets": "scan files for secrets", // pragma: allowlist secret
	pytest: "run Python tests",
	ruff: "lint or format Python code",
	black: "format Python code",
	mypy: "type-check Python code",
	tsc: "type-check or compile TypeScript",
	eslint: "lint JavaScript/TypeScript",
	prettier: "format code",
	code: "open VS Code",
	vim: "edit a file in Vim",
	nano: "edit a file in nano",
	xargs: "run a command once per input item",
	timeout: "run a command with a time limit",
	nohup: "run a command that keeps going after logout",
	time: "run a command and time it",
	watch: "re-run a command repeatedly",
	for: "start a shell loop",
	while: "start a shell loop",
	do: "loop body (part of a for/while loop)",
	done: "end of a shell loop",
	if: "start a shell condition",
	then: "condition body (part of an if)",
	fi: "end of a shell condition",
};

/** Subcommand descriptions, keyed by command then first subcommand word. */
const SUBCOMMAND_INFO: Record<string, Record<string, string>> = {
	git: {
		status: "show changed files",
		diff: "show changes",
		log: "show commit history",
		show: "show a commit or file at a revision",
		blame: "show who last changed each line",
		branch: "list, create or delete branches",
		checkout: "switch branches or restore files",
		switch: "switch branches",
		restore: "restore files (can discard changes)",
		add: "stage changes for commit",
		commit: "record staged changes",
		push: "upload commits to the remote",
		pull: "download and merge remote changes",
		fetch: "download remote changes (no merge)",
		merge: "merge another branch",
		rebase: "replay commits on another base (rewrites history)",
		reset: "move HEAD (can discard changes)",
		revert: "undo a commit with a new commit",
		stash: "shelve local changes",
		clone: "copy a repository",
		init: "create a repository",
		remote: "manage remotes",
		tag: "list or create tags",
		clean: "delete untracked files",
		rm: "delete files and stage the removal",
		mv: "move or rename tracked files",
		config: "read or change git settings",
		"cherry-pick": "copy a commit onto this branch",
		"rev-parse": "resolve revision names",
		"ls-files": "list tracked files",
		grep: "search tracked files",
	},
	gh: {
		pr: "work with pull requests",
		issue: "work with issues",
		repo: "work with repositories",
		run: "work with Actions runs",
		workflow: "work with Actions workflows",
		release: "work with releases",
		api: "call the GitHub API",
		auth: "manage GitHub login",
		search: "search GitHub",
	},
	npm: {
		install: "install dependencies",
		i: "install dependencies",
		ci: "clean-install dependencies from the lockfile",
		test: "run the project's tests",
		run: "run a package.json script",
		start: "run the start script",
		publish: "publish the package to the registry",
		uninstall: "remove a dependency",
		update: "update dependencies",
		ls: "list installed packages",
		view: "show package info",
		audit: "check dependencies for vulnerabilities",
	},
	uv: {
		sync: "install the locked dependencies into .venv",
		lock: "update uv.lock",
		add: "add a dependency",
		remove: "remove a dependency",
		run: "run a command in the project environment",
		init: "create a project",
		venv: "create a virtual environment",
		pip: "pip-compatible package commands",
		tool: "manage Python tools",
		python: "manage Python versions",
		build: "build the package",
		publish: "upload the package",
		version: "show or change the project version",
	},
	terraform: {
		init: "download providers and set up the backend",
		validate: "check configuration syntax",
		fmt: "format configuration files",
		plan: "preview infrastructure changes",
		apply: "change real infrastructure",
		destroy: "delete real infrastructure",
		test: "run configuration tests",
		import: "bring existing resources under management",
		state: "inspect or edit state",
		output: "show output values",
		show: "show state or a plan",
		workspace: "manage workspaces",
	},
	docker: {
		ps: "list containers",
		images: "list images",
		build: "build an image",
		run: "start a new container",
		exec: "run a command inside a container",
		logs: "show container logs",
		stop: "stop containers",
		rm: "delete containers",
		rmi: "delete images",
		pull: "download an image",
		push: "upload an image",
		compose: "manage multi-container apps",
		system: "manage Docker (prune can delete data)",
	},
	kubectl: {
		get: "list resources",
		describe: "show resource details",
		logs: "show pod logs",
		apply: "create or update resources",
		delete: "delete resources",
		exec: "run a command in a pod",
		edit: "edit a live resource",
		scale: "change replica count",
		rollout: "manage deployments",
		"port-forward": "forward a local port to a pod",
		config: "manage kubeconfig",
	},
	brew: {
		install: "install a package",
		uninstall: "remove a package",
		upgrade: "upgrade packages",
		update: "update Homebrew itself",
		list: "list installed packages",
		info: "show package info",
		search: "search packages",
	},
	pip: {
		install: "install packages",
		uninstall: "remove packages",
		list: "list installed packages",
		show: "show package info",
		freeze: "print installed packages",
	},
	cargo: {
		build: "build the project",
		run: "build and run the project",
		test: "run tests",
		check: "type-check the project",
		add: "add a dependency",
		install: "install a binary",
	},
	go: {
		build: "build packages",
		run: "build and run a program",
		test: "run tests",
		get: "add or update a dependency",
		install: "install a binary",
		mod: "manage modules",
		vet: "check code for mistakes",
		fmt: "format code",
	},
};
SUBCOMMAND_INFO.pip3 = SUBCOMMAND_INFO.pip;
SUBCOMMAND_INFO.tofu = SUBCOMMAND_INFO.terraform;
SUBCOMMAND_INFO.pnpm = SUBCOMMAND_INFO.npm;

/** Wrappers that run another command; explained as "<what it does>: <inner command>". */
const WRAPPER_INFO: Record<string, string> = {
	sudo: "as root",
	doas: "as root",
	env: "with changed environment",
	nohup: "ignoring hangups",
	time: "timed",
	command: "bypassing aliases",
	nice: "at lower priority",
	timeout: "with a time limit",
	xargs: "once per input item",
	watch: "repeatedly",
	caffeinate: "keeping the Mac awake",
	exec: "replacing the shell",
};
/** Wrappers whose first non-flag argument is a value, not the inner command. */
const WRAPPER_TAKES_VALUE = new Set(["timeout"]);

/** Notes for risky or notable flags, appended in parentheses. */
function flagNotes(cmd: string, args: string[]): string[] {
	const notes: string[] = [];
	const shortFlags = args.filter((a) => /^-[A-Za-z]+$/.test(a)).join("");
	const has = (...names: string[]) => names.some((n) => args.includes(n));
	if (cmd === "rm" || cmd === "cp" || cmd === "chmod" || cmd === "chown") {
		if (/[rR]/.test(shortFlags) || has("--recursive")) notes.push("recursive");
	}
	if (cmd === "rm" || cmd === "cp" || cmd === "mv" || cmd === "ln") {
		if (shortFlags.includes("f") || has("--force")) notes.push("forced");
	}
	if (cmd === "sed" && (shortFlags.includes("i") || args.some((a) => a.startsWith("--in-place")))) notes.push("edits files in place");
	if (cmd === "git" && has("--force", "-f", "--force-with-lease")) notes.push("forced");
	if (cmd === "git" && args[0] === "reset" && has("--hard")) notes.push("discards local changes");
	if (cmd === "git" && args[0] === "clean" && /[fdx]/.test(shortFlags)) notes.push("deletes files");
	if (cmd === "curl" && has("-X", "--request", "-d", "--data", "--data-raw", "-F", "--form", "-T", "--upload-file")) notes.push("sends data");
	if ((cmd === "curl" || cmd === "wget") && has("-o", "-O", "--output")) notes.push("writes a file");
	if ((cmd === "python" || cmd === "python3" || cmd === "node") && has("-c", "-e", "-")) notes.push("inline code");
	if (has("-y", "--yes", "-auto-approve", "--auto-approve")) notes.push("auto-confirms");
	return notes;
}

const firstNonFlag = (args: string[]) => args.find((a) => !a.startsWith("-"));

/** One-line, plain-language description of a single command segment. */
export function explainSegment(tokens: string[], depth = 0): string {
	const first = firstCommandIndex(tokens);
	const assigned = tokens.slice(0, first).map((t) => t.slice(0, t.indexOf("=")));
	if (first >= tokens.length) {
		return assigned.length > 0 ? `set shell variable${assigned.length > 1 ? "s" : ""} ${assigned.join(", ")}` : "empty command";
	}
	const withVars = assigned.length > 0 ? ` (with ${assigned.join(", ")} set)` : "";
	const cmd = commandName(tokens[first]);
	const args = tokens.slice(first + 1);

	// Wrappers: describe the inner command too (best effort, display only).
	if (WRAPPER_INFO[cmd] && depth < 3) {
		let k = 0;
		while (k < args.length && (args[k].startsWith("-") || ASSIGNMENT.test(args[k]))) k++;
		if (WRAPPER_TAKES_VALUE.has(cmd)) k++;
		const inner = args.slice(k);
		if (inner.length > 0) return `run ${WRAPPER_INFO[cmd]}: ${explainSegment(inner, depth + 1)}${withVars}`;
	}

	let base: string;
	if (isGcpTool(cmd)) {
		const words = args.filter((a) => !a.startsWith("-")).slice(0, 3).join(" ");
		const cls = classifyGcpCommand([cmd, ...args]);
		const kind = cls?.kind === "read-only" ? "read-only" : "may change cloud resources";
		base = `${COMMAND_INFO[cmd]}${words ? `: ${words}` : ""} (${kind})`;
	} else {
		const sub = firstNonFlag(args);
		const subInfo = sub !== undefined ? SUBCOMMAND_INFO[cmd]?.[sub] : undefined;
		const info = COMMAND_INFO[cmd];
		if (subInfo) base = `${info ?? cmd}: ${subInfo}`;
		else if (info) base = info;
		else return `"${cmd}": no built-in description (try: man ${cmd})${withVars}`;
	}
	const notes = flagNotes(cmd, args);
	return `${base}${notes.length > 0 ? ` (${notes.join(", ")})` : ""}${withVars}`;
}

const EXPLAIN_SEGMENT_WIDTH = 40;

/** "<segment> — <explanation>", one line per segment. */
export function explainLines(segments: string[][]): string[] {
	return segments.map((tokens) => {
		const text = tokens.join(" ").replace(/\s+/g, " ");
		const shown = text.length > EXPLAIN_SEGMENT_WIDTH ? `${text.slice(0, EXPLAIN_SEGMENT_WIDTH - 1)}…` : text;
		return `${shown} — ${explainSegment(tokens)}`;
	});
}

/** One-line hint for an "Always allow" rule candidate. */
export function describeRule(rule: string, tokens: string[]): string {
	const words = normalizeWhitespace(rule).split(" ");
	if (words.length === tokens.length) return "only this exact command (extra arguments also allowed)";
	if (words.length === 1) return `every "${rule}" command, with any arguments`;
	return `every command starting with "${rule}"`;
}

// ─────────────────────────────────────────────────────────────────────────────
// Prompt screens and approval flow (pure; the TUI renders the Screen)
// ─────────────────────────────────────────────────────────────────────────────

export const CHOICE_ALLOW_ONCE = "Allow once";
export const CHOICE_ALWAYS = "Always allow";
export const CHOICE_DENY = "Deny";
export const CHOICE_BACK = "← Back";
export const CHOICE_CANCEL_RULE = "Cancel (deny)";

export type LineStyle = "title" | "heading" | "muted" | "warning" | "error" | "code";

export interface ScreenLine {
	text: string;
	style?: LineStyle;
	/** Never wrap: keep it on one line and cut it at the screen edge. */
	oneLine?: boolean;
}

export interface Choice {
	label: string;
	/** One-line explanation shown next to the label. */
	hint?: string;
}

export interface Screen {
	body: ScreenLine[];
	choices: Choice[];
	/** Label returned when the user presses Escape. */
	escape: string;
	escapeHint: string;
}

const MAIN_HINTS: Record<string, string> = {
	[CHOICE_ALLOW_ONCE]: "run it this time only",
	[CHOICE_ALWAYS]: "pick a rule to save, then run it",
	[CHOICE_DENY]: "block it and tell the agent you said no",
};

export function promptChoices(e: Evaluation): string[] {
	return e.allowAlways ? [CHOICE_ALLOW_ONCE, CHOICE_ALWAYS, CHOICE_DENY] : [CHOICE_ALLOW_ONCE, CHOICE_DENY];
}

export function promptBody(e: Evaluation): ScreenLine[] {
	const lines: ScreenLine[] = [{ text: "🔐 The agent wants to run a shell command:", style: "title" }, { text: "" }];
	for (const l of e.command.split("\n")) lines.push({ text: `  ${l}`, style: "code" });
	if (e.segments.length > 0) {
		lines.push({ text: "" }, { text: "What each part does:", style: "heading" });
		for (const l of explainLines(e.segments)) lines.push({ text: `  • ${l}`, oneLine: true });
	}
	lines.push({ text: "" }, { text: "Approval needed because:", style: "heading" });
	for (const r of e.reasons) lines.push({ text: `  • ${r}` });
	if (e.gcp.length > 0) {
		lines.push({ text: "" }, { text: "GCP:", style: "heading" });
		for (const t of e.gcp) {
			if (t.protected) lines.push({ text: `  ⚠️  WARNING: targets PROTECTED project "${t.project}"`, style: "error" });
			lines.push({ text: `  ${t.tool} ${t.verb} — ${t.kind}`, style: t.kind === "mutating" ? "warning" : undefined });
			lines.push({ text: `    project: ${t.project}` });
			lines.push({ text: `    account: ${t.account}` });
		}
	}
	if (!e.allowAlways) {
		lines.push({ text: "" }, { text: '("Always allow" not offered: an allowlist rule would not change this decision.)', style: "muted" });
	}
	return lines;
}

/** Plain-text prompt (used as the fallback when the custom TUI is unavailable). */
export function formatPrompt(e: Evaluation): string {
	return `${promptBody(e).map((l) => l.text).join("\n")}\n`;
}

export function mainScreen(e: Evaluation): Screen {
	return {
		body: promptBody(e),
		choices: promptChoices(e).map((label) => ({ label, hint: MAIN_HINTS[label] })),
		escape: CHOICE_DENY,
		escapeHint: "deny",
	};
}

export function ruleScreen(tokens: string[], candidates: string[], index: number, total: number): Screen {
	const step = total > 1 ? ` (${index + 1} of ${total})` : "";
	return {
		body: [
			{ text: `Rule to add${step} for:`, style: "title" },
			{ text: "" },
			{ text: `  ${tokens.join(" ")}`, style: "code" },
			{ text: `  • ${explainSegment(tokens)}`, oneLine: true },
			{ text: "" },
			{ text: "A rule allows every command that starts with its words.", style: "muted" },
		],
		choices: [
			...candidates.map((label) => ({ label, hint: describeRule(label, tokens) })),
			{ label: CHOICE_BACK, hint: index === 0 ? "return to Allow once / Always allow / Deny" : "return to the previous rule" },
			{ label: CHOICE_CANCEL_RULE, hint: "block this command" },
		],
		escape: CHOICE_BACK,
		escapeHint: "back",
	};
}

export type Decision =
	| { action: "once" }
	| { action: "always"; rules: string[] }
	| { action: "deny"; reason: string; error?: string };

/** Shows a screen and resolves with the chosen label (undefined = Escape). */
export type AskScreen = (screen: Screen) => Promise<string | undefined>;

/**
 * Runs the approval dialog: main prompt, then (for "Always allow") one rule picker per
 * unmatched segment. "← Back" in a rule picker returns to the previous step.
 */
export async function runApprovalFlow(e: Evaluation, ask: AskScreen): Promise<Decision> {
	const denied: Decision = { action: "deny", reason: `User denied: ${e.command}` };
	main: for (;;) {
		const choice = (await ask(mainScreen(e))) ?? CHOICE_DENY;
		if (choice === CHOICE_ALLOW_ONCE) return { action: "once" };
		if (choice !== CHOICE_ALWAYS || !e.allowAlways) return denied;

		const segments = e.unmatchedSegments;
		const picked: string[] = [];
		let i = 0;
		while (i < segments.length) {
			const candidates = suggestRules(segments[i]);
			if (candidates.length === 0) {
				return {
					action: "deny",
					reason: `User denied (no safe rule could be built): ${e.command}`,
					error: `no safe rule can be built for: ${segments[i].join(" ")}`,
				};
			}
			const pick = (await ask(ruleScreen(segments[i], candidates, i, segments.length))) ?? CHOICE_BACK;
			if (pick === CHOICE_BACK) {
				if (i === 0) continue main;
				i--;
				picked.length = i;
				continue;
			}
			if (!candidates.includes(pick)) return { action: "deny", reason: `User denied (cancelled rule selection): ${e.command}` };
			picked.length = i;
			picked.push(pick);
			i++;
		}
		return { action: "always", rules: picked };
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Scroll layout (pure)
// ─────────────────────────────────────────────────────────────────────────────

/** Rows left for Pi's footer/status below the prompt. */
const RESERVED_ROWS = 4;
const MIN_VIEWPORT_ROWS = 3;

/** Rows used by everything except the scrollable body. */
export function chromeRows(choiceCount: number): number {
	// top border, scroll indicator, blank, choices, blank, key help, bottom border
	return 1 + 1 + 1 + choiceCount + 1 + 1 + 1;
}

export function viewportRows(terminalRows: number, choiceCount: number): number {
	return Math.max(MIN_VIEWPORT_ROWS, terminalRows - RESERVED_ROWS - chromeRows(choiceCount));
}

export function clampScroll(top: number, contentRows: number, viewport: number): number {
	return Math.max(0, Math.min(top, contentRows - viewport));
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

type PiTui = typeof import("@earendil-works/pi-tui");
let piTuiPromise: Promise<PiTui> | undefined;
/** Loaded lazily so the pure code above can be tested with plain `node --test`. */
function loadPiTui(): Promise<PiTui> {
	piTuiPromise ??= import("@earendil-works/pi-tui");
	return piTuiPromise;
}

/**
 * Shows a Screen as a scrollable dialog: the body scrolls (PgUp/PgDn, Shift+↑↓, Home/End),
 * the choices stay pinned below it. Resolves with the chosen label, or screen.escape on Escape.
 */
function showScreen(ctx: ExtensionContext, screen: Screen, tuiLib: PiTui): Promise<string | undefined> {
	const { matchesKey, truncateToWidth, wrapTextWithAnsi } = tuiLib;
	return ctx.ui.custom<string | undefined>(
		(tui, theme, keybindings, done) => {
			let selected = 0;
			let top = 0;
			let viewport = MIN_VIEWPORT_ROWS;
			let cached: { width: number; rows: number; lines: string[] } | undefined;
			let bodyCache: { width: number; lines: string[] } | undefined;

			const paint = (style: LineStyle | undefined, s: string): string => {
				switch (style) {
					case "title":
						return theme.bold(theme.fg("accent", s));
					case "heading":
						return theme.bold(s);
					case "muted":
						return theme.fg("muted", s);
					case "warning":
						return theme.fg("warning", s);
					case "error":
						return theme.bold(theme.fg("error", s));
					default:
						return s;
				}
			};

			/** Body lines wrapped (or cut, for oneLine) to the width; styled after wrapping. */
			const bodyLines = (width: number): string[] => {
				if (bodyCache?.width === width) return bodyCache.lines;
				const out: string[] = [];
				for (const line of screen.body) {
					if (line.oneLine || line.text === "") {
						out.push(truncateToWidth(paint(line.style, line.text), width));
						continue;
					}
					const indent = (/^\s*/.exec(line.text)?.[0] ?? "").slice(0, Math.floor(width / 2));
					const rest = line.text.slice(indent.length);
					const cont = indent + (rest.startsWith("• ") ? "  " : "");
					const pieces = wrapTextWithAnsi(rest, Math.max(1, width - cont.length));
					pieces.forEach((p, k) => out.push(truncateToWidth(paint(line.style, (k === 0 ? indent : cont) + p), width)));
				}
				bodyCache = { width, lines: out };
				return out;
			};

			const render = (width: number): string[] => {
				const rows = tui.terminal.rows;
				if (cached && cached.width === width && cached.rows === rows) return cached.lines;
				const body = bodyLines(width);
				const maxViewport = viewportRows(rows, screen.choices.length);
				const scrollable = body.length > maxViewport;
				viewport = scrollable ? maxViewport : body.length;
				top = clampScroll(top, body.length, viewport);

				const border = theme.fg("accent", "─".repeat(Math.max(1, width)));
				const lines: string[] = [border, ...body.slice(top, top + viewport)];
				if (scrollable) {
					const below = body.length - top - viewport;
					const where = `${top > 0 ? `↑ ${top} more above` : "top"} · ${below > 0 ? `↓ ${below} more below` : "end"}`;
					lines.push(truncateToWidth(theme.fg("dim", `  ── ${where} ──`), width));
				}
				lines.push("");
				const labelWidth = Math.max(...screen.choices.map((c) => c.label.length));
				screen.choices.forEach((c, idx) => {
					const isSel = idx === selected;
					const label = isSel ? theme.fg("accent", `→ ${c.label.padEnd(labelWidth)}`) : `  ${c.label.padEnd(labelWidth)}`;
					const hint = c.hint ? theme.fg("dim", `  ${c.hint}`) : "";
					lines.push(truncateToWidth(label + hint, width));
				});
				lines.push("");
				const scrollHelp = scrollable ? "PgUp/PgDn or Shift+↑↓ scroll  Home/End  " : "";
				lines.push(truncateToWidth(theme.fg("dim", `↑↓ choose  enter select  ${scrollHelp}esc ${screen.escapeHint}`), width));
				lines.push(border);
				cached = { width, rows, lines };
				return lines;
			};

			const handleInput = (data: string): void => {
				const n = screen.choices.length;
				if (keybindings.matches(data, "tui.select.pageUp") || matchesKey(data, "pageUp")) top -= Math.max(1, viewport - 1);
				else if (keybindings.matches(data, "tui.select.pageDown") || matchesKey(data, "pageDown")) top += Math.max(1, viewport - 1);
				else if (matchesKey(data, "shift+up")) top -= 1;
				else if (matchesKey(data, "shift+down")) top += 1;
				else if (matchesKey(data, "home")) top = 0;
				else if (matchesKey(data, "end")) top = Number.MAX_SAFE_INTEGER;
				else if (keybindings.matches(data, "tui.select.up")) selected = (selected - 1 + n) % n;
				else if (keybindings.matches(data, "tui.select.down")) selected = (selected + 1) % n;
				else if (keybindings.matches(data, "tui.select.confirm")) return done(screen.choices[selected].label);
				else if (keybindings.matches(data, "tui.select.cancel")) return done(screen.escape);
				else return;
				cached = undefined; // top is clamped in render()
				tui.requestRender();
			};

			return {
				render,
				handleInput,
				invalidate: () => {
					cached = undefined;
					bodyCache = undefined;
				},
			};
		},
		{ blocked: { kind: "permission", message: "Approve shell command?" } },
	);
}

/** Scrollable dialog, falling back to the plain select dialog if the TUI library can't load. */
async function askScreen(ctx: ExtensionContext, screen: Screen): Promise<string | undefined> {
	let tuiLib: PiTui | undefined;
	try {
		tuiLib = await loadPiTui();
	} catch {
		tuiLib = undefined;
	}
	if (tuiLib && typeof ctx.ui.custom === "function") return showScreen(ctx, screen, tuiLib);
	const text = `${screen.body.map((l) => l.text).join("\n")}\n`;
	const labels = screen.choices.map((c) => (c.hint ? `${c.label} — ${c.hint}` : c.label));
	const picked = await ctx.ui.select(text, labels);
	return picked === undefined ? undefined : screen.choices[labels.indexOf(picked)]?.label;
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

	const decision = await runApprovalFlow(evaluation, (screen) => askScreen(ctx, screen));
	if (decision.action === "once") return undefined;
	if (decision.action === "always") {
		const rules = decision.rules;
		try {
			updateAllowRules(GLOBAL_CONFIG_PATH, (allow) => [...allow, ...rules]);
			ctx.ui.notify(`bash-permissions: added ${rules.map((r) => `"${r}"`).join(", ")} to ${GLOBAL_CONFIG_PATH}`, "info");
		} catch (err) {
			// The user did approve this run, so it still goes ahead once.
			ctx.ui.notify(`bash-permissions: could not save rule: ${(err as Error).message}. Allowing once.`, "error");
		}
		return undefined;
	}
	if (decision.error) ctx.ui.notify(`bash-permissions: ${decision.error}`, "error");
	return { block: true, reason: decision.reason };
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
