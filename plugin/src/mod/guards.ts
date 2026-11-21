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
const SHELLS = /^(?:sh|bash|zsh|dash|ksh)$/;
// Control-flow keywords count as wrappers, so the command after `do` or `then` is judged like any other.
const WRAPPERS = new Set(["sudo", "command", "time", "env", "nohup", "exec", "{", "}", "!", "if", "then", "else", "elif", "while", "until", "do"]);
// Wrappers with options before the command, and the options that take a value; timeout also takes a duration.
const OPTION_WRAPPERS = new Map([
  ["timeout", /^(?:-s|--signal|-k|--kill-after)$/],
  ["nice", /^(?:-n|--adjustment)$/],
  ["xargs", /^(?:-[InPLdsEa]|--max-args|--max-procs|--max-lines|--delimiter|--arg-file)$/],
]);

/** Where the command name sits after assignments and wrappers, and the wrappers skipped on the way. */
function leadEnd(words: string[]): { at: number; via: string[] } {
  const via: string[] = [];
  let at = 0;
  while (at < words.length) {
    const word = words[at] ?? "";
    const valued = OPTION_WRAPPERS.get(word);
    if (/^[A-Za-z_]\w*=/.test(word)) at++;
    else if (WRAPPERS.has(word)) via.push(words[at++] ?? "");
    else if (valued) {
      via.push(word);
      at++;
      while ((words[at] ?? "").startsWith("-")) at += valued.test(words[at] ?? "") ? 2 : 1;
      if (word === "timeout") at++;
    } else break;
  }
  return { at, via };
}

/**
 * One simple command: leading assignments, the wrappers skipped before its name (`via`), the command name, its words
 * unquoted (empty ones kept), its own heredoc bodies, and `piped`: every heredoc body and quoted string of the whole
 * command, which a command reading stdin may get.
 */
type Segment = { env: string[]; via: string[]; head: string; args: string[]; bodies: string[]; piped: string[] };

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
    const { at, via } = leadEnd(words);
    const env = words.slice(0, at).filter((w) => /^[A-Za-z_]\w*=/.test(w));
    // A leading backslash (`\git`) only skips aliases; the command is the same.
    const head = (words[at] ?? "").replace(/^\\/, "").split("/").pop() ?? "";
    return { env, via, head, args: words.slice(at + 1), bodies: own, piped: [...bodies, ...quoted] };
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
// A plain string literal; one with `$` (a template or shell expansion) is not literal.
const LITERAL = /^\s*(['"`])([^'"`$]*)\1\s*$/;
// Python's open(), Node's fs.open/openSync: they write when the mode (second argument or mode=) has w, a, x or +.
const OPEN_CALL = /\bopen(?:Sync)?\(/g;
/** A call that changes files, and the arguments naming them; a move's source is deleted, so it counts too. */
type Writer = { call: RegExp; at: number[] };
const PY_WRITERS: Writer[] = [
  { call: /\bshutil\.(?:copy|copy2|copyfile|copytree)\(/g, at: [1] },
  { call: /\bshutil\.move\(|\bos\.(?:rename|renames|replace)\(/g, at: [0, 1] },
  { call: /\bshutil\.rmtree\(|\bos\.(?:remove|unlink|rmdir|removedirs|mkdir|makedirs|truncate)\(/g, at: [0] },
];
const JS_WRITERS: Writer[] = [
  {
    call: /\b(?:writeFileSync|appendFileSync|writeFile|appendFile|createWriteStream|rmSync|rmdirSync|unlinkSync|mkdirSync|truncateSync)\(|\.(?:rm|rmdir|unlink|mkdir|truncate)\(/g,
    at: [0],
  },
  { call: /\b(?:cpSync|copyFileSync)\(|\.(?:cp|copyFile)\(/g, at: [1] },
  { call: /\brenameSync\(|\.rename\(/g, at: [0, 1] },
];
// A pathlib write or delete, with the path when it is a literal Path('...'); an `os.` call is a PY_WRITERS one.
const PATH_WRITE = /(?:\bPath\(\s*(['"])([^'"]*)\1\s*\)|(?<!\bos))\.(?:write_text|write_bytes|unlink|rmdir|touch|mkdir)\(/g;
// Calls that run a command, checked as a Bash command of its own; Node's only when the code names child_process.
const PY_RUNS = /\b(?:subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|os\.(?:system|popen|exec\w*|spawn\w*))\(/g;
const JS_RUNS = /\b(?:execSync|execFileSync|spawnSync|exec|execFile|spawn)\(/g;
const TOO_DEEP = "shell nesting too deep to check; refused";

const literal = (arg: string): string | null => LITERAL.exec(arg)?.[2] ?? null;

/** The top-level arguments of a call or list that opens just before `from`, trimmed; quotes and brackets stay whole. */
function callArgs(code: string, from: number): string[] {
  const args: string[] = [];
  let depth = 0;
  let quote = "";
  let start = from;
  let end = code.length;
  for (let i = from; i < code.length; i++) {
    const c = code[i] ?? "";
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
    } else if (c === "'" || c === '"' || c === "`") quote = c;
    else if ("([{".includes(c)) depth++;
    else if (")]}".includes(c) && depth-- === 0) {
      end = i;
      break;
    } else if (c === "," && depth === 0) {
      args.push(code.slice(start, i));
      start = i + 1;
    }
  }
  args.push(code.slice(start, end));
  const trimmed = args.map((a) => a.trim());
  // `f()` and a trailing comma leave an empty last argument, which is none.
  return trimmed[trimmed.length - 1] === "" ? trimmed.slice(0, -1) : trimmed;
}

/** A word quoted for Bash so shellWrites reads it back as one word. */
function shellQuote(word: string): string {
  if (/^[\w@%+=:,./-]+$/.test(word)) return word;
  return word.includes("'") ? `"${word.replace(/(["\\$`])/g, "\\$1")}"` : `'${word}'`;
}

/** The literal strings of a `[...]` list, or null when it is not a list of literals. */
function listWords(arg: string): string[] | null {
  if (!/^\[[\s\S]*\]$/.test(arg)) return null;
  const items = callArgs(arg, 1).map(literal);
  return items.every((x) => x !== null) ? (items as string[]) : null;
}

/** The Bash text a run call starts: a literal command string with any literal argument list, or a literal list. */
function runCommand(args: string[]): string | null {
  const shell = literal(args[0] ?? "");
  if (shell === null) return listWords(args[0] ?? "")?.map(shellQuote).join(" ") ?? null;
  const rest = (args[1] ?? "").startsWith("[") ? listWords(args[1] ?? "") : [];
  return rest === null ? null : [shell, ...rest.map(shellQuote)].join(" ");
}

/** Whether open() arguments open for writing: a mode with w, a, x or +, or a mode that is not a literal. */
function opensForWrite(args: string[]): boolean {
  const named = args.find((a) => /^mode\s*=/.test(a))?.replace(/^mode\s*=/, "");
  const mode = named ?? (/^\w+\s*=/.test(args[1] ?? "") ? undefined : args[1]);
  if (mode === undefined) return false;
  const text = literal(mode);
  return text === null || /[wax+]/.test(text);
}

/** The files inline code changes (null for a path that is not a literal) and the commands it runs (null likewise). */
function codeCalls(code: string, python: boolean): { targets: (string | null)[]; commands: (string | null)[] } {
  const targets: (string | null)[] = [];
  const commands: (string | null)[] = [];
  const argsOf = (m: RegExpMatchArray) => callArgs(code, (m.index ?? 0) + m[0].length);
  for (const writer of python ? PY_WRITERS : JS_WRITERS) {
    for (const m of code.matchAll(writer.call)) {
      const args = argsOf(m);
      for (const i of writer.at) targets.push(literal(args[i] ?? ""));
    }
  }
  for (const m of code.matchAll(OPEN_CALL)) {
    const args = argsOf(m);
    if (opensForWrite(args)) targets.push(literal(args[0] ?? ""));
  }
  if (python) for (const m of code.matchAll(PATH_WRITE)) targets.push(m[2] ?? null);
  const runs = python ? PY_RUNS : /child_process/.test(code) ? JS_RUNS : null;
  for (const m of runs ? code.matchAll(runs) : []) commands.push(runCommand(argsOf(m)));
  return { targets, commands };
}

/** The code an interpreter runs inline: its -c (Python) or -e/-p (Node) value, else stdin unless it runs a script or tests. */
function inlineCode(seg: Segment, python: boolean): string[] {
  const flag = python ? /^-[A-Za-z]*c$/ : /^(?:-[ep]+|--eval|--print)$/;
  const at = seg.args.findIndex((a) => flag.test(a));
  if (at >= 0) return [seg.args[at + 1] ?? ""];
  // A redirection word (`<<EOF`, `2>&1`) is not a script operand.
  const operand = (a: string) => a !== "-" && !a.startsWith("-") && !/^(?:\d*|&)[<>]/.test(a);
  if (seg.args.some((a) => a === "--test" || operand(a))) return [];
  return stdinCode(seg);
}

/** Why an interpreter's inline code may change files outside temp folders, or null. */
function interpreterReason(seg: Segment, dir: string, depth: number): string | null {
  const python = seg.head.startsWith("python");
  const { targets, commands } = codeCalls(inlineCode(seg, python).join("\n"), python);
  for (const target of targets) {
    if (target === null) return `${seg.head} code writes a path that is not a literal; use a literal temp path`;
    const path = resolvePath(dir, target);
    if (!outsideTree(path)) return `write to ${path} refused; use a temp folder`;
  }
  for (const command of commands) {
    if (command === null) return `${seg.head} code runs a command that is not a literal; pass it as a literal string or list`;
    const why = writeReason(command, dir, depth + 1);
    if (why) return why;
  }
  return null;
}

const GIT_TREE = "changes the working tree; compare with `git show HEAD:path` instead";
const GIT_HISTORY = "changes commits and the working tree; inspect with `git log` or `git show <rev>` instead";
// Git subcommands that change the working tree, the index or refs, and what a read-only agent can run instead.
const GIT_REFUSED = new Map([
  ["stash", "changes the working tree; compare with `git show HEAD:path` or read stashes with `git stash show -p` instead"],
  ["clean", "deletes untracked files; preview them with `git clean -n` instead"],
  ["switch", GIT_TREE],
  ["checkout", GIT_TREE],
  ["restore", GIT_TREE],
  ["reset", "moves HEAD and the index; compare with `git diff <rev>` instead"],
  ["commit", GIT_HISTORY],
  ["merge", GIT_HISTORY],
  ["am", GIT_HISTORY],
  ["cherry-pick", GIT_HISTORY],
  ["revert", GIT_HISTORY],
  ["rebase", GIT_HISTORY],
  ["pull", GIT_HISTORY],
  ["branch", "changes branches; list them with `git branch -a` instead"],
  ["tag", "changes tags; list them with `git tag -l` instead"],
  ["update-ref", "changes refs; read them with `git show-ref` instead"],
]);
const BRANCH_WRITE = /^--(?:delete|move|copy|force|set-upstream-to|unset-upstream|edit-description|track|no-track|create-reflog)(?:=|$)/;
const BRANCH_LIST = /^--(?:list|all|remotes|contains|no-contains|merged|no-merged|points-at|show-current)(?:=|$)/;
const TAG_WRITE = /^--(?:delete|annotate|sign|local-user|force|message|file|edit|create-reflog)(?:=|$)/;
const TAG_LIST = /^--(?:list|contains|no-contains|merged|no-merged|points-at|verify)(?:=|$)/;

/** Whether a stash, clean, branch or tag command only reads: a stash listed or shown, a dry run, or a listing. */
function gitReads(sub: string, rest: string[]): boolean {
  const short = (letters: RegExp) => rest.some((a) => /^-[A-Za-z]/.test(a) && letters.test(a.slice(1)));
  const long = (re: RegExp) => rest.some((a) => re.test(a));
  const named = rest.some((a) => !a.startsWith("-"));
  if (sub === "stash") return rest[0] === "list" || rest[0] === "show";
  // `-e` takes an attached pattern (`-enode_modules`), so only an `n` before any `e` in a cluster is a dry run.
  if (sub === "clean") return rest.some((a) => /^-[A-Za-df-z]*n/.test(a)) || rest.includes("--dry-run");
  if (sub === "branch") return !short(/[dDmMcCfu]/) && !long(BRANCH_WRITE) && (!named || short(/[lar]/) || long(BRANCH_LIST));
  if (sub === "tag") return !short(/[dasufmFe]/) && !long(TAG_WRITE) && (!named || short(/[lnv]/) || long(TAG_LIST));
  return false;
}

/** Whether a git command deletes stashes, branches, tags or refs, which a worktree in a temp folder shares with the repo. */
function deletesRefs(sub: string, rest: string[]): boolean {
  const flag = (re: RegExp) => rest.some((a) => re.test(a));
  if (sub === "stash") return rest[0] === "drop" || rest[0] === "clear";
  if (sub === "branch") return flag(/^-[A-Za-z]*[dD]/) || rest.includes("--delete");
  if (sub === "tag") return flag(/^-[A-Za-z]*d/) || rest.includes("--delete");
  return sub === "update-ref" && flag(/^-[A-Za-z]*d$/);
}

/**
 * Why a git command changes the repo, or null when it only reads or works in a temp folder: `dir` moved by each
 * `-C`, the last one winning.
 */
function gitReason(args: string[], dir: string): string | null {
  const at = gitSubAt(args);
  let repo = dir;
  for (let i = 0; i < at; i++) if (args[i] === "-C") repo = resolvePath(repo, args[++i] ?? "");
  if (deletesRefs(args[at] ?? "", args.slice(at + 1))) {
    return `git ${args[at]} deletes refs a temp worktree shares with the repo, so it is refused even there; ` +
      "read them with `git stash list`, `git branch -a`, `git tag -l` or `git show-ref` instead";
  }
  if (outsideTree(repo)) return null;
  if (shellWrites(["git", ...args].map(shellQuote).join(" "))?.includes(REPO_WRITE)) return `write to <repo> at ${repo} refused; use a temp folder`;
  const sub = args[at] ?? "";
  const rest = args.slice(at + 1);
  const dry = rest.some((a) => a === "-n" || a === "--dry-run");
  const check = rest.some((a) => /^--(?:check|stat|numstat|summary)$/.test(a)) && !rest.includes("--apply");
  if (((sub === "rm" || sub === "mv") && !dry) || (sub === "apply" && !check)) return `git ${sub} changes files in the repo; refused`;
  const why = GIT_REFUSED.get(sub);
  return why && !gitReads(sub, rest) ? `git ${sub} ${why}` : null;
}

// Perl calls that run commands or change files; a backtick runs a command too.
const PERL_CALL = /\b(?:system|exec|qx|unlink|rename|mkdir|rmdir)\b|`/;

/** Whether a perl open() writes or pipes: a mode or 2-arg spec starting with >, +>, +< or |, or ending with |. */
function perlOpenWrites(code: string): boolean {
  for (const m of code.matchAll(/\bopen\b\s*\(?/g)) {
    const from = (m.index ?? 0) + m[0].length;
    // Without parentheses the arguments run to the statement's `;`.
    const stop = code.indexOf(";", from);
    const spec = callArgs(stop < 0 ? code : code.slice(0, stop), from)[1];
    if (spec === undefined) continue;
    const text = /^(['"])(.*)\1$/s.exec(spec)?.[2];
    if (text === undefined || /^\s*(?:\+?>|\+<|\|)|\|\s*$/.test(text)) return true;
  }
  return false;
}

/** Why a perl command may change files: -i in any spelling, or inline code that runs commands, deletes or writes. */
function perlReason(seg: Segment): string | null {
  const { args } = seg;
  if (args.some((a) => /^-[acnpsTtuUWXwl0-9]*i/.test(a))) return "perl -i edits files in place; print the result with `perl -pe` instead";
  const flags = args.flatMap((a, i) => (/^-[A-Za-z0-9]*[eE]$/.test(a) ? [args[i + 1] ?? ""] : []));
  const code = (flags.length > 0 ? flags : stdinCode(seg)).join("\n");
  if (PERL_CALL.test(code) || perlOpenWrites(code)) {
    return "perl code may run commands or change files; use python3 or node with literal temp paths";
  }
  return null;
}

/** Why a find command may change files: -delete, or an -exec/-ok command that writes. */
function findReason(args: string[], dir: string, depth: number): string | null {
  if (args.includes("-delete")) return "find -delete removes files; list them with find alone instead";
  for (let i = 0; i < args.length; i++) {
    if (!/^-(?:exec|execdir|ok|okdir)$/.test(args[i] ?? "")) continue;
    // `\;` ends the segment at `;`, leaving a lone backslash word.
    const end = args.findIndex((a, k) => k > i && /^(?:\\?;|\+|\\)$/.test(a));
    const words = args.slice(i + 1, end < 0 ? undefined : end);
    const head = (words[0] ?? "").split("/").pop() ?? "";
    if (shellWrites(words.map(shellQuote).join(" ")) !== null) return `find ${args[i]} ${head} changes the files find lists; list them with find alone instead`;
    const why = segmentUnverified({ env: [], via: [], head, args: words.slice(1), bodies: [], piped: [] }, dir, depth + 1);
    if (why) return why;
  }
  return null;
}

/** Why one simple command may change files the shell write targets do not show, or null when it does not. */
function segmentUnverified(seg: Segment, dir: string, depth: number): string | null {
  if (depth > MAX_NESTING) return TOO_DEEP;
  const { head, args, via } = seg;
  const words = [head, ...args].map(shellQuote).join(" ");
  if (via.includes("xargs") && shellWrites(words) !== null) {
    return `xargs ${head} changes the files named on stdin; list them with \`xargs echo\` or copy them to a temp folder first`;
  }
  // shellWrites does not see a command behind timeout, nice or a brace, so its write targets are checked here.
  const wrapped = via.length > 0 ? targetsReason(shellWrites(words) ?? [], dir) : null;
  if (wrapped) return wrapped;
  if (INTERPRETER.test(head)) return interpreterReason(seg, dir, depth);
  if (head === "perl") return perlReason(seg);
  if (head === "ruby" && (args.some((a) => /^-[A-Za-z]*e$/.test(a)) || stdinCode(seg).length > 0)) {
    return "ruby inline code is not checked; use python3 or node with literal temp paths";
  }
  if (head === "patch" && !args.includes("--dry-run")) return "patch edits files in place; refused";
  if (head === "git") return gitReason(args, dir);
  if (head === "find") return findReason(args, dir, depth);
  for (const inner of nested(seg)) {
    const why = writeReason(inner, dir, depth + 1);
    if (why) return why;
  }
  return null;
}

/**
 * The first reason any part of a Bash command may write outside temp folders unseen by shellWrites, or null.
 * Nesting deeper than MAX_NESTING is refused, so a crafted command cannot exhaust the stack.
 */
function unverifiedWrite(command: string, dir: string, depth = 0): string | null {
  if (depth > MAX_NESTING) return TOO_DEEP;
  let at = dir;
  for (const seg of segments(command)) {
    // A later cd moves where git and relative paths run; one inside a subshell counts too, erring toward refusing.
    if (seg.head === "cd" || seg.head === "pushd") at = cdTo(at, seg.args.find((a) => a === "-" || !a.startsWith("-")));
    else if (seg.head === "popd") at = UNKNOWN_DIR;
    const why = segmentUnverified(seg, at, depth);
    if (why) return why;
  }
  return null;
}

/** Why any shellWrites target lies outside the temp folders, resolved from `dir`, or null. */
function targetsReason(targets: string[], dir: string): string | null {
  for (const target of targets) {
    if (target === DYNAMIC_WRITE) return "write target not literal; use a literal temp path";
    // A repo-wide git write is judged by gitReason, which knows the folder `git -C` names.
    if (target === REPO_WRITE) continue;
    const path = resolvePath(dir, target);
    if (!outsideTree(path)) return `write to ${path} refused; use a temp folder`;
  }
  return null;
}

/**
 * Why a Bash command run in `cwd` may write outside temp folders: a shell write target, or a write shellWrites cannot
 * see. Leading cds move the folder for both; later ones move it for the segments after them.
 */
function writeReason(command: string, cwd: string, depth: number): string | null {
  const { dir, rest } = leadingCd(command, cwd);
  return targetsReason(shellWrites(command) ?? [], dir) ?? unverifiedWrite(rest, dir, depth);
}

// The folder after a cd the text cannot resolve (`cd -`, `popd`, `cd "$HOME"`); it is never a temp folder.
const UNKNOWN_DIR = "<unknown folder>";

/** Where `cd <target>` or `pushd <target>` moves from `dir`; UNKNOWN_DIR for no target, `-`, `~`, `+N` or one with `$`. */
function cdTo(dir: string, target: string | undefined): string {
  if (target === undefined || target === "-" || /^[~+]|[$`]/.test(target)) return UNKNOWN_DIR;
  return resolvePath(dir, target);
}

/** A command's leading `cd <dir> &&` steps folded into `cwd` as cdTo does, and the command after them. */
function leadingCd(command: string, cwd: string): { dir: string; rest: string } {
  let dir = cwd;
  let rest = command;
  for (let m = LEAD_CD.exec(rest); m; m = LEAD_CD.exec(rest)) {
    dir = cdTo(dir, (m[1] ?? "").replace(/^["']|["']$/g, ""));
    rest = rest.slice(m[0].length);
  }
  return { dir, rest };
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
  const why = writeReason(command, cwd, 0);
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
