/**
 * Tool guards, run on `tool.call`: a squeeze-pattern Bash command is denied with a pointer to
 * `haikrew squeeze`, a large text file read without a line range is denied with an outline, and a Bash
 * command that skips git hooks is denied.
 * Deny-and-redirect, never allow, so the user's permission rules still judge any redirected command.
 */
import { isObject } from "./api.ts";
import type { Input, Next } from "./api.ts";
import { modelFamily, rowFor } from "./crew.ts";
import { DYNAMIC_WRITE, outsideTree, REPO_WRITE, shellWrites } from "./shell-writes.ts";

/** The `guards` section of settings. */
export type GuardsSettings = { read_only_agents: boolean };
/** The `squeeze` section of settings. */
export type SqueezeSettings = { enabled: boolean; patterns: string[]; max_lines: number; wrap_prefix: string };
/** The `read_guard` section of settings. */
export type ReadGuardSettings = { enabled: boolean; max_lines: number };
/** The `checks` section of settings. */
export type ChecksSettings = { guard_hooks: boolean; seam_check: boolean; token_limits: string[]; token_effort_scale: boolean };

// Leading `cd X &&` or variable assignments such as `A=1 `, stripped repeatedly before pattern matching.
const LEAD = /^\s*(?:cd\s+\S+\s*&&\s*|[A-Za-z_]\w*=\S*\s+)/;
// A command that already runs through haikrew squeeze, bare or via python3/node on the bin path.
const ALREADY = /^(?:(?:python3?|node)\s+)?["']?\S*haikrew(?:\.mjs)?["']?\s+squeeze\b/;
const DEF = /^\s*(?:(?:pub|async|ex[p]ort|static|default)\s+)*(?:def|class|fn|func|struct|impl|enum|interface|type|ex[p]ort)\b|^#+\s/;
// [p] keeps the directory scan from reading the keyword as a shell command; ^#+\s is a Markdown heading.
const OUTLINE_MAX = 60;
// One `token_limits` entry: a model family and its limit in new-work tokens.
const LIMIT = /^(haiku|sonnet|opus)=(\d+)$/;
// The multiplier on a limit for each effort when token_effort_scale is on; an effort not listed, or none, counts as x1.
const EFFORT_SCALE = new Map([["low", 0.5], ["medium", 1], ["high", 1.5], ["xhigh", 2], ["max", 3]]);

/** True when a pattern compiles and matches the start of `core`; malformed patterns never crash the hook. */
function matchesPattern(pattern: string, core: string): boolean {
  try {
    return new RegExp(`^(?:${pattern})`).test(core);
  } catch {
    return false;
  }
}

/**
 * Bash: deny a squeeze-pattern command and name `node "<root>/bin/haikrew.mjs" squeeze --max-lines <n> [--wrap "<prefix>"] -- <command>`.
 */
export function squeeze(cfg: SqueezeSettings, e: Input, root: string, next: Next): unknown {
  const command = String(e.command || "");
  const core = stripLead(command);
  if (!cfg.enabled || ALREADY.test(core) || !cfg.patterns.some((p) => matchesPattern(p, core))) {
    return next(e);
  }
  const wrap = cfg.wrap_prefix ? ` --wrap "${cfg.wrap_prefix}"` : "";
  // A leading `cd x &&` or `A=1` stays in the shell: squeeze spawns its command directly, so neither would work after `--`.
  const trimmed = command.trimEnd();
  const lead = trimmed.slice(0, trimmed.length - core.length);
  return {
    deny: `Run it through squeeze instead: ${lead}node "${root}/bin/haikrew.mjs" squeeze --max-lines ${cfg.max_lines}${wrap} -- ${core}`,
  };
}

/**
 * Bash: deny a command that skips git hooks, with the way out: fix the hook's report, or turn the guard off.
 */
export function hookGuard(cfg: ChecksSettings, e: Input, next: Next): unknown {
  if (!cfg.guard_hooks || !skipsHooks(String(e.command))) return next(e);
  return {
    deny: "HaiKrew refuses commands that skip git hooks (--no-verify, core.hooksPath). Fix what the hook reports " +
      "and run the command without skipping hooks, or turn off checks.guard_hooks in /haikrew settings.",
  };
}

// Command separators, read only outside quotes: ;, &&, ||, |, newlines, and the edges of a subshell or a command
// substitution (`(`, `)`, `$(`, a backtick), so a command inside one is judged on its own.
const SEPARATORS = /&&|\|\||;|\||\n|[()`]/;
// How deep `sh -c`, `eval` and shell heredocs may nest before the guards refuse instead of reading further.
const MAX_NESTING = 8;
// A heredoc: its opening line, then its body up to the delimiter line or the end of the command.
const HEREDOC = /(<<-?\s*(['"]?)(\w+)\2)([^\n]*)\n([\s\S]*?)(?:\n[ \t]*\3[ \t]*(?=\n|$)|$)/g;
// A quoted string, masked as NUL and its index so spaces and separators inside it are not read as shell.
const QUOTE = /"((?:[^"\\]|\\.)*)"|'([^']*)'/g;
const QUOTE_MARK = /\u0000(\d+)/g;
const BODY_MARK = /\u0001(\d+)/g;
const SHELLS = /^(?:sh|bash|zsh|dash)$/;
const WRAPPERS = new Set(["sudo", "command", "time", "env", "nohup", "exec", "xargs", "{", "}", "!"]);

/**
 * One simple command: leading assignments, the command name, its words unquoted (empty ones kept), its own heredoc
 * bodies, and `piped`: every heredoc body and quoted string of the whole command, which a command reading stdin may get.
 */
type Segment = { env: string[]; head: string; args: string[]; bodies: string[]; piped: string[] };

/**
 * A command with its heredoc bodies and quoted strings masked: `flat` is the shell text left, `doubled` marks the
 * double-quoted strings and `expanded` the bodies with an unquoted delimiter, the ones where the shell substitutes.
 */
type Lexed = { flat: string; quoted: string[]; doubled: boolean[]; bodies: string[]; expanded: boolean[] };

/** Masks a command's heredoc bodies, then its quoted strings. Quoted text keeps body marks, so bodies are never re-read. */
function lex(command: string): Lexed {
  const bodies: string[] = [];
  const expanded: boolean[] = [];
  // The body mark goes right after `<<DELIM`, so the body stays with that command even when `| tail` follows.
  const masked = command.replace(HEREDOC, (_m, open: string, q: string, _d: string, rest: string, body: string) => {
    bodies.push(body);
    expanded.push(q === "");
    return `${open} \u0001${bodies.length - 1} ${rest}`;
  });
  const quoted: string[] = [];
  const doubled: boolean[] = [];
  // A backslash-newline continues the line; joined only once bodies are out, so a body line ending in `\` keeps its
  // delimiter.
  const flat = masked.replace(/\\\r?\n/g, " ").replace(QUOTE, (_m, dq: string | undefined, sq: string | undefined) => {
    quoted.push(dq !== undefined ? dq.replace(/\\(["\\$`])/g, "$1") : (sq ?? ""));
    doubled.push(dq !== undefined);
    return `\u0000${quoted.length - 1}`;
  });
  return { flat, quoted, doubled, bodies, expanded };
}

/** A Bash command split into simple commands. Text matching, not a shell parser: quotes and heredocs stay with their command. */
function segments(command: string): Segment[] {
  const { flat, quoted: raw, bodies } = lex(command);
  const withBodies = (s: string) => s.replace(BODY_MARK, (_m, i: string) => bodies[Number(i)] ?? "");
  const quoted = raw.map(withBodies);
  return flat.split(SEPARATORS).map((piece) => {
    const words: string[] = [];
    const own: string[] = [];
    for (const w of piece.trim().split(/\s+/).filter(Boolean)) {
      if (/^\u0001\d+$/.test(w)) own.push(withBodies(w));
      else words.push(w.replace(QUOTE_MARK, (_m, i: string) => quoted[Number(i)] ?? ""));
    }
    let at = 0;
    while (at < words.length && (/^[A-Za-z_]\w*=/.test(words[at] ?? "") || WRAPPERS.has(words[at] ?? ""))) at++;
    const env = words.slice(0, at).filter((w) => w.includes("="));
    // A leading backslash (`\git`) only skips aliases; the command is the same.
    const head = (words[at] ?? "").replace(/^\\/, "").split("/").pop() ?? "";
    return { env, head, args: words.slice(at + 1), bodies: own, piped: [...bodies, ...quoted] };
  });
}

/** The code a segment reads from stdin or a heredoc: its own bodies, else, with no operand but `-`, all piped text. */
function stdinCode({ args, bodies, piped }: Segment): string[] {
  if (bodies.length > 0) return bodies;
  return args.every((a) => a === "-" || a.startsWith("-")) ? piped : [];
}

/** The commands a segment runs as shell code of their own: `sh -c '<cmd>'`, `eval <cmd>`, or stdin fed to a shell. */
function nested(seg: Segment): string[] {
  const { head, args, bodies } = seg;
  if (head === "eval") return [args.join(" ")];
  if (!SHELLS.test(head)) return [];
  const at = args.findIndex((a) => /^-[A-Za-z]*c[A-Za-z]*$/.test(a));
  return at >= 0 ? [args[at + 1] ?? "", ...bodies] : stdinCode(seg);
}

/** Where git's subcommand sits in its arguments, after global options (`-C`, `-c` and `--config-env` take a value). */
function gitSubAt(args: string[]): number {
  let i = 0;
  while (i < args.length && (args[i] ?? "").startsWith("-")) i += ["-C", "-c", "--config-env"].includes(args[i] ?? "") ? 2 : 1;
  return i;
}

// A git config key naming core.hooksPath (git keys ignore case), alone or as key=value.
const HOOKS_KEY = /^core\.hookspath(?:=|$)/i;
// git config options that read, list or remove a key instead of setting it.
const CONFIG_READ = /^(?:--get|--get-all|--get-regexp|--get-urlmatch|--unset|--unset-all|--list|-l)$/;

/** Whether git's arguments set core.hooksPath: a `-c`/`--config-env` global, or `git config` with a value for the key. */
function gitSetsHooks(args: string[]): boolean {
  const at = gitSubAt(args);
  for (let i = 0; i < at; i++) {
    const opt = args[i] ?? "";
    if ((opt === "-c" || opt === "--config-env") && HOOKS_KEY.test(args[i + 1] ?? "")) return true;
    if (opt.startsWith("--config-env=") && HOOKS_KEY.test(opt.slice("--config-env=".length))) return true;
  }
  if (args[at] !== "config") return false;
  const rest = args.slice(at + 1);
  const key = rest.findIndex((a) => HOOKS_KEY.test(a));
  if (key < 0 || rest.some((a) => CONFIG_READ.test(a)) || /^(?:get|list|unset)$/.test(rest[0] ?? "")) return false;
  return (rest[key] ?? "").includes("=") || rest.slice(key + 1).some((a) => !a.startsWith("--"));
}

/**
 * The commands the shell substitutes (`$(...)`, "`...`") inside double-quoted strings and inside heredoc bodies with an
 * unquoted delimiter. A `<<'EOF'` or `<<"EOF"` body is literal text, such as a commit message, and is not read.
 */
function substitutions(command: string): string[] {
  const { quoted, doubled, bodies, expanded } = lex(command);
  const texts = [...quoted.filter((_q, i) => doubled[i]), ...bodies.filter((_b, i) => expanded[i])];
  return texts.flatMap((t) => [...t.matchAll(/\$\(([^)]*)\)|`([^`]*)`/g)].map((s) => s[1] ?? s[2] ?? ""));
}

/**
 * Whether a Bash command skips git hooks: a git command with `--no-verify` or one that sets core.hooksPath, or an
 * assignment naming it (GIT_CONFIG_PARAMETERS, GIT_CONFIG_KEY_<n>). Plain text inside a commit message never counts.
 * Nesting deeper than MAX_NESTING counts as skipping, so a crafted command cannot exhaust the stack.
 */
function skipsHooks(command: string, depth = 0): boolean {
  if (depth > MAX_NESTING) return true;
  const inner = (c: string) => skipsHooks(c, depth + 1);
  return substitutions(command).some(inner) || segments(command).some((seg) => {
    const assigns = seg.head === "export" ? [...seg.env, ...seg.args] : seg.env;
    // git may follow a wrapper this list does not know (timeout 60 git, nice git), so find it among the words.
    const words = [seg.head, ...seg.args];
    const git = words.findIndex((w) => w.replace(/^\\/, "").split("/").pop() === "git");
    const gitArgs = git >= 0 ? words.slice(git + 1) : [];
    return gitArgs.includes("--no-verify") || gitSetsHooks(gitArgs) || assigns.some((a) => /core\.hookspath/i.test(a)) ||
      nested(seg).some(inner);
  });
}

// Interpreters whose inline code (-c, -e, a heredoc) can write files the shell text does not show.
const INTERPRETER = /^(?:python[\d.]*|node|bun|deno|ts-node)$/;
// Python's open(...) with its arguments; it writes when a mode is 'w', 'a' or 'x'.
const OPEN_CALL = /\bopen\(([^)]*)\)/g;
const OPEN_MODE = /['"][wax][+b]*['"]/;
// Node's fs writers and their first argument.
const FS_CALL = /\b(?:writeFileSync|appendFileSync|writeFile|appendFile)\(([^,)]*)/g;
// A pathlib write, with the path when it is a literal Path('...').
const PATH_WRITE = /(?:\bPath\(\s*(['"])([^'"]*)\1\s*\))?\.write_(?:text|bytes)\(/g;
// A plain string literal; one with `$` (a template or shell expansion) is not literal.
const LITERAL = /^\s*(['"`])([^'"`$]*)\1\s*$/;

/** The files inline code writes: each writer call's path, or null when that path is not a string literal. */
function codeTargets(code: string): (string | null)[] {
  const literal = (arg: string) => LITERAL.exec(arg)?.[2] ?? null;
  const targets: (string | null)[] = [];
  for (const m of code.matchAll(OPEN_CALL)) {
    if (OPEN_MODE.test(m[1] ?? "")) targets.push(literal((m[1] ?? "").split(",")[0] ?? ""));
  }
  for (const m of code.matchAll(FS_CALL)) targets.push(literal(m[1] ?? ""));
  for (const m of code.matchAll(PATH_WRITE)) targets.push(m[2] ?? null);
  return targets;
}

/** Why one simple command may change files the shell write targets do not show, or null when it does not. */
function segmentUnverified(seg: Segment, dir: string, depth: number): string | null {
  const { head, args } = seg;
  if (INTERPRETER.test(head)) {
    for (const target of codeTargets([...args, ...stdinCode(seg)].join("\n"))) {
      if (target === null) return `${head} code writes a path that is not a literal; use a literal temp path`;
      const path = resolvePath(dir, target);
      if (!outsideTree(path)) return `write to ${path} refused; use a temp folder`;
    }
    return null;
  }
  if (head === "patch" && !args.includes("--dry-run")) return "patch edits files in place; refused";
  if (head === "git") {
    const at = gitSubAt(args);
    const sub = args[at] ?? "";
    const rest = args.slice(at + 1);
    const dry = rest.some((a) => a === "-n" || a === "--dry-run");
    const check = rest.some((a) => /^--(?:check|stat|numstat|summary)$/.test(a)) && !rest.includes("--apply");
    if (((sub === "rm" || sub === "mv") && !dry) || (sub === "apply" && !check)) return `git ${sub} changes files in the repo; refused`;
    return null;
  }
  for (const inner of nested(seg)) {
    const why = unverifiedWrite(inner, dir, depth + 1);
    if (why) return why;
  }
  return null;
}

/**
 * The first reason any part of a Bash command may write outside temp folders unseen by shellWrites, or null.
 * Nesting deeper than MAX_NESTING is refused, so a crafted command cannot exhaust the stack.
 */
function unverifiedWrite(command: string, dir: string, depth = 0): string | null {
  if (depth > MAX_NESTING) return "shell nesting too deep to check; refused";
  for (const seg of segments(command)) {
    const why = segmentUnverified(seg, dir, depth);
    if (why) return why;
  }
  return null;
}

// Subagent types that review or search and never write: their Bash writes stay in scratch space.
const READ_ONLY_TYPES = new Set(["haiku-checker", "sonnet-reviewer", "Explore"]);

/** Whether a subagent type is read-only (checker, reviewer, Explore), with or without a `<plugin>:` prefix. */
export function isReadOnlyType(type: string): boolean {
  return READ_ONLY_TYPES.has(type) || READ_ONLY_TYPES.has(type.slice(type.indexOf(":") + 1));
}

/**
 * The type of a subagent: its crew row's when the row knows it, else the live agent list's, since a foreground agent's
 * row gets its type only after its Agent call returns. "" when neither knows it or the list cannot be read.
 */
export async function callerType(list: () => Promise<unknown>, id: string): Promise<string> {
  const known = rowFor(id, Date.now())?.type;
  if (known && known !== "agent") return known;
  try {
    const agents = await list();
    const live = Array.isArray(agents) ? agents.find((a) => isObject(a) && a.id === id) : undefined;
    return isObject(live) && typeof live.type === "string" ? live.type : "";
  } catch {
    return "";
  }
}

/** Folds `path` against `dir` into a clean path (`.` and `..` resolved); a relative path stays relative when `dir` is "". */
export function resolvePath(dir: string, path: string): string {
  const abs = path.startsWith("/");
  const out: string[] = [];
  for (const seg of (abs ? path : `${dir}/${path}`).split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") out.pop();
    else out.push(seg);
  }
  return (abs || dir.startsWith("/") ? "/" : "") + out.join("/");
}

// A leading `cd <dir> &&` or `cd <dir>;`, one per match.
const LEAD_CD = /^\s*cd\s+("[^"]*"|'[^']*'|[^\s;&|]+)\s*(?:&&|;)\s*/;

/** The directory a Bash command runs in: `cwd`, moved by each leading `cd <dir>`. */
export function commandDir(command: string, cwd: string): string {
  let dir = cwd;
  let rest = command;
  let m = LEAD_CD.exec(rest);
  while (m) {
    dir = resolvePath(dir, (m[1] ?? "").replace(/^["']|["']$/g, ""));
    rest = rest.slice(m[0].length);
    m = LEAD_CD.exec(rest);
  }
  return dir;
}

/**
 * Bash: deny a write by a read-only subagent (checker, reviewer, Explore) to a path outside the temp folders and a
 * scratchpad. Relative targets resolve from the command's directory (`cwd`, moved by a leading `cd`). A target with
 * `$` or a backtick cannot be resolved, so it is denied too. `type` is the caller's subagent type; the main loop
 * passes "" and is never denied.
 */
export function readOnlyGuard(cfg: GuardsSettings, type: string, e: Input, cwd: string, next: Next): unknown {
  if (!cfg.read_only_agents || !isReadOnlyType(type)) return next(e);
  const command = String(e.command || "");
  // The unverified-writer check runs even when shellWrites sees no write: it also reads subshells and continued lines.
  const writes = shellWrites(command) ?? [];
  const dir = commandDir(command, cwd);
  for (const target of writes) {
    if (target === DYNAMIC_WRITE) return { deny: `${type} is read-only: write target not literal; use a literal temp path` };
    const path = target === REPO_WRITE ? dir : resolvePath(dir, target);
    if (outsideTree(path)) continue;
    const shown = target === REPO_WRITE ? `<repo> at ${path}` : path;
    return { deny: `${type} is read-only: write to ${shown} refused; use a temp folder` };
  }
  const why = unverifiedWrite(command, dir);
  return why ? { deny: `${type} is read-only: ${why}` } : next(e);
}

/**
 * The new-work tokens one subagent may use before its token warning, for its model and effort. A model with no
 * entry, or a limit of 0, never warns (0). An unknown model takes the smallest positive limit, so an unfamiliar
 * model is still watched. With token_effort_scale on, the limit is multiplied by the effort and rounded.
 */
export function tokenLimit(checks: Pick<ChecksSettings, "token_limits" | "token_effort_scale">, model: string, effort?: string): number {
  const limits = new Map<string, number>();
  for (const entry of checks.token_limits) {
    const m = LIMIT.exec(entry);
    if (m) limits.set(m[1] ?? "", Number(m[2]));
  }
  const family = modelFamily(model);
  let base = limits.get(family) ?? 0;
  if (family === "unknown") {
    const positive = [...limits.values()].filter((n) => n > 0);
    base = positive.length ? Math.min(...positive) : 0;
  }
  if (base <= 0 || !checks.token_effort_scale) return base;
  return Math.round(base * (EFFORT_SCALE.get(effort ?? "") ?? 1));
}

/**
 * Read: a text file over max_lines read without offset/limit is denied, with its line count and an outline
 * of definition lines so the caller can ask for a ranged read. `text` is the file's content, or null when it
 * could not be read; unreadable or binary files go on unchanged.
 */
export function readGuard(cfg: ReadGuardSettings, e: Input, text: string | null, next: Next): unknown {
  if (!cfg.enabled || e.offset != null || e.limit != null || text === null) return next(e);
  const file = String(e.file_path || "");
  if (text.includes("\u0000")) return next(e);
  const lines = splitLines(text);
  if (lines.length <= cfg.max_lines) return next(e);
  const outline = lines.flatMap((line, i) =>
    DEF.test(line) ? [`${i + 1}: ${[...line.trim()].slice(0, 120).join("")}`] : []);
  return {
    deny: `${file} is ${lines.length} lines, over the ${cfg.max_lines}-line limit. Read it with a range: ` +
      "give offset and limit (for example offset=1, limit=200), choosing from this outline:\n" +
      outline.slice(0, OUTLINE_MAX).join("\n"),
  };
}

/** Lines of text, a trailing newline not counting as an extra line. */
export function splitLines(text: string): string[] {
  const lines = text.split(/\r\n|\r|\n/);
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/** The command with leading `cd X &&` and variable assignments removed. */
function stripLead(command: string): string {
  let prev: string | null = null;
  while (prev !== command) {
    prev = command;
    command = command.replace(LEAD, "");
  }
  return command.trim();
}
