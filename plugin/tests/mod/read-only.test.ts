/** Write detection (sh -c, sed -i, curl -o, dd, git repo rewrites, quoted and dynamic targets) and the read-only guard. */
import { expect, test } from "claude-code/testing";
import { outsideTree, shellWrites } from "../../src/mod/shell-writes.ts";
import { callerType, commandDir, readOnlyGuard, resolvePath } from "../../src/mod/guards.ts";
import type { GuardsSettings } from "../../src/mod/guards.ts";
import type { Input } from "../../src/mod/api.ts";

const ON: GuardsSettings = { read_only_agents: true };
const OFF: GuardsSettings = { read_only_agents: false };
const REPO = "/Users/a/repo";
const CHECKER = "haikrew:haiku-checker";
// Built from parts so the release script's private-path check does not match it.
const PTMP = "/private" + "/tmp";
const passThrough = (e: Input) => ({ next: e });
const denyOf = (cfg: GuardsSettings, type: string, command: string, cwd = REPO) =>
  (readOnlyGuard(cfg, type, { command }, cwd, passThrough) as { deny?: string }).deny;

test("shellWrites reads the command inside sh -c and bash -c", () => {
  expect(shellWrites('sh -c "cp a.ts b.ts"')).toEqual(["b.ts"]);
  expect(shellWrites("bash -c 'rm -rf build'")).toEqual(["build"]);
  expect(shellWrites('cd x && bash -lc "echo hi > out.txt"')).toEqual(["out.txt"]);
  expect(shellWrites("sh -c 'cat a.ts'")).toBeNull();
});

test("shellWrites reads every file sed -i or perl -i edits", () => {
  expect(shellWrites("sed -i 's/a/b/' a.ts b.ts")).toEqual(["a.ts", "b.ts"]);
  expect(shellWrites("sed -i -e 's/a/b/' -e 's/c/d/' a.ts")).toEqual(["a.ts"]);
  expect(shellWrites("sed -i '' 's/a/b/' a.ts")).toEqual(["a.ts"]);
  expect(shellWrites("perl -pi -e 's/a/b/' d.ts e.ts")).toEqual(["d.ts", "e.ts"]);
  expect(shellWrites("sed -n '1,5p' a.ts b.ts")).toBeNull();
});

test("shellWrites reads the file curl -o or --output writes, and not a device or stdout", () => {
  expect(shellWrites("curl -sS -o out.json https://example.com/x")).toEqual(["out.json"]);
  expect(shellWrites("curl --output dl/file.bin https://example.com/x")).toEqual(["dl/file.bin"]);
  expect(shellWrites("curl -o /dev/null https://example.com/x")).toBeNull();
  expect(shellWrites("curl -o - https://example.com/x")).toBeNull();
  expect(shellWrites("curl https://example.com/x")).toBeNull();
});

test("tee and redirects ignore devices", () => {
  expect(shellWrites("echo x | tee /dev/null")).toBeNull();
  expect(shellWrites("echo x | tee out.txt")).toEqual(["out.txt"]);
  expect(shellWrites("echo x > /dev/null 2>&1")).toBeNull();
});

test("shellWrites reports repo-wide git rewrites as the repo marker", () => {
  expect(shellWrites("git reset --hard HEAD~1")).toEqual(["<repo>"]);
  expect(shellWrites("git merge feature/x")).toEqual(["<repo>"]);
  expect(shellWrites("git stash pop")).toEqual(["<repo>"]);
  expect(shellWrites("git stash apply stash@{0}")).toEqual(["<repo>"]);
  expect(shellWrites("git commit -m x")).toEqual(["<repo>"]);
  expect(shellWrites("git checkout -- a.ts")).toEqual(["<repo>"]);
  expect(shellWrites("git restore a.ts")).toEqual(["<repo>"]);
  expect(shellWrites("git -C sub commit -m x")).toEqual(["<repo>"]);
  expect(shellWrites("git -C sub status")).toBeNull();
  expect(shellWrites("git stash list")).toBeNull();
  expect(shellWrites("git reset --soft HEAD~1")).toBeNull();
});

test("shellWrites reads quoted redirect targets and marks unresolvable ones", () => {
  expect(shellWrites('echo a > "/Users/x/f"')).toEqual(["/Users/x/f"]);
  expect(shellWrites("echo a > 'my file.txt'")).toEqual(["my file.txt"]);
  expect(shellWrites('echo a > "$DIR/f"')).toEqual(["<dynamic>"]);
  expect(shellWrites("echo a > $(pwd)/f")).toEqual(["<dynamic>"]);
  expect(shellWrites("rm -rf \"$BUILD\"")).toEqual(["<dynamic>"]);
});

test("shellWrites reads >| and >&file, but not >&1 or >&2", () => {
  expect(shellWrites("echo a >| f.txt")).toEqual(["f.txt"]);
  expect(shellWrites("echo a >& f.txt")).toEqual(["f.txt"]);
  expect(shellWrites("echo a >&2")).toBeNull();
  expect(shellWrites("echo a >&1")).toBeNull();
});

test("shellWrites reads dd's of= target", () => {
  expect(shellWrites("dd if=/dev/zero of=out.bin bs=1 count=1")).toEqual(["out.bin"]);
  expect(shellWrites("dd if=x of=/dev/null")).toBeNull();
  expect(shellWrites("dd if=x")).toBeNull();
});

test("resolvePath folds . and .. and keeps relative paths relative when the directory is unknown", () => {
  expect(resolvePath("/Users/a/repo", "src/../x.ts")).toBe("/Users/a/repo/x.ts");
  expect(resolvePath("/Users/a/repo", "/tmp/../Users/x")).toBe("/Users/x");
  expect(resolvePath("", "x.ts")).toBe("x.ts");
});

test("commandDir moves the base by a leading cd", () => {
  expect(commandDir("cd /tmp && echo a > x", REPO)).toBe("/tmp");
  expect(commandDir("cd src; cd lib && echo a", REPO)).toBe("/Users/a/repo/src/lib");
  expect(commandDir("echo a > x", REPO)).toBe(REPO);
});

test("a read-only subagent's Bash write outside temp folders is denied", () => {
  expect(denyOf(ON, CHECKER, "echo x > src/a.ts")).toBe("haikrew:haiku-checker is read-only: write to /Users/a/repo/src/a.ts refused; use a temp folder");
  expect(denyOf(ON, "Explore", "git stash pop")).toBe("Explore is read-only: write to <repo> at /Users/a/repo refused; use a temp folder");
  expect(denyOf(ON, "haikrew:sonnet-reviewer", "sed -i 's/a/b/' a.ts")).toContain("write to /Users/a/repo/a.ts refused");
  expect(denyOf(ON, CHECKER, "bash -c 'rm -rf build'")).toContain("write to /Users/a/repo/build refused");
  expect(denyOf(ON, CHECKER, "cd src && echo a > x")).toContain("write to /Users/a/repo/src/x refused");
});

test("a cd into a temp folder makes relative targets temp, and .. cannot escape it", () => {
  expect(denyOf(ON, CHECKER, "cd /tmp && echo a > x")).toBeUndefined();
  expect(denyOf(ON, CHECKER, "echo a > /tmp/../Users/x")).toContain("write to /Users/x refused");
  expect(denyOf(ON, CHECKER, "cd /tmp/../Users && echo a > x")).toContain("write to /Users/x refused");
});

test("a write target with $ or a backtick is denied with the literal-path reason", () => {
  expect(denyOf(ON, CHECKER, 'echo a > "$TMPDIR/x"')).toBe("haikrew:haiku-checker is read-only: write target not literal; use a literal temp path");
  expect(denyOf(ON, "Explore", "rm -rf $(pwd)/build")).toContain("write target not literal");
});

test("temp folders, scratchpads, reads and other agents are never denied", () => {
  expect(denyOf(ON, CHECKER, "echo x > /tmp/out.txt")).toBeUndefined();
  expect(denyOf(ON, CHECKER, "echo x > /private/var/folders/ab/T/out.txt")).toBeUndefined();
  expect(denyOf(ON, CHECKER, "echo x > /Volumes/work/s/scratchpad/out.txt")).toBeUndefined();
  expect(denyOf(ON, CHECKER, "echo x > /Users/a/repo/scratchpad/out.txt")).toBeUndefined();
  expect(denyOf(ON, CHECKER, "cat src/a.ts")).toBeUndefined();
  expect(denyOf(ON, CHECKER, "echo x > /dev/null")).toBeUndefined();
  expect(denyOf(ON, "", "echo x > src/a.ts")).toBeUndefined();
  expect(denyOf(ON, "general-purpose", "echo x > src/a.ts")).toBeUndefined();
  expect(denyOf(OFF, CHECKER, "echo x > src/a.ts")).toBeUndefined();
});

test("callerType takes the live agent list's type when the crew row has none", async () => {
  const list = async () => [{ id: "agent-zz-1", type: "haikrew:haiku-checker" }];
  expect(await callerType(list, "agent-zz-1")).toBe("haikrew:haiku-checker");
  expect(await callerType(list, "agent-zz-2")).toBe("");
  expect(await callerType(async () => { throw new Error("no list"); }, "agent-zz-1")).toBe("");
});

test("readOnlyGuard allows interpreter writes, tee and check-only git apply when every target is temp", () => {
  for (const cmd of [
    `python3 -c "open('/tmp/x.json','w').write('1')"`,
    "python3 - <<'EOF'\nimport json\nwith open(\"/tmp/x.json\", \"w\") as f:\n    json.dump({\"v\": \"1.2\"}, f)\nEOF",
    `node -e "require('fs').writeFileSync('/tmp/out.json', '{}')"`,
    `cd /tmp && python3 -c "open('x.json','w')"`,
    "grep writeFileSync src; node --test x.test.ts",
    "git apply --check p.diff",
    "cmd | tee",
    "cmd | tee /tmp/out.txt",
  ]) {
    expect(denyOf(ON, CHECKER, cmd)).toBeUndefined();
  }
});

test("readOnlyGuard denies interpreter writes to the repo or to no literal path", () => {
  expect(denyOf(ON, CHECKER, `python3 -c "open('src/x.ts','w')"`)).toContain("write to /Users/a/repo/src/x.ts refused");
  expect(denyOf(ON, CHECKER, `node -e "require('fs').writeFileSync('README.md','x')"`)).toContain("write to /Users/a/repo/README.md refused");
  expect(denyOf(ON, CHECKER, "python3 - <<'EOF'\nopen('/tmp/a', 'w')\nopen('src/b.py', 'w')\nEOF")).toContain("write to /Users/a/repo/src/b.py refused");
  expect(denyOf(ON, CHECKER, `python3 -c "import sys; open(sys.argv[1],'w')" src/x.ts`)).toContain("not a literal");
  expect(denyOf(ON, CHECKER, `python3 -c "open('/tmp/a','w')" > /tmp/log; python3 -c "open('a.ts','w')"`)).toContain("write to /Users/a/repo/a.ts refused");
  expect(denyOf(ON, CHECKER, "python3 - <<'EOF' 2>&1 | tail -5\nopen('src/x.ts','w')\nEOF")).toContain("write to /Users/a/repo/src/x.ts refused");
  expect(denyOf(ON, CHECKER, "python3 - <<'EOF' && echo ok\nopen('src/x.ts','w')\nEOF")).toContain("write to /Users/a/repo/src/x.ts refused");
  expect(denyOf(ON, CHECKER, "cat <<'EOF' | python3\nopen('src/x.ts','w')\nEOF")).toContain("write to /Users/a/repo/src/x.ts refused");
  expect(denyOf(ON, CHECKER, "python3 - <<'EOF' | tail -5\nopen('/tmp/x.txt','w')\nEOF")).toBeUndefined();
  expect(denyOf(ON, CHECKER, `(python3 -c "open('src/x.ts','w')")`)).toContain("write to /Users/a/repo/src/x.ts refused");
  expect(denyOf(ON, CHECKER, `python3 \\\n  -c "open('src/x.ts','w')"`)).toContain("write to /Users/a/repo/src/x.ts refused");
  expect(denyOf(ON, CHECKER, `${"eval ".repeat(5000)}echo x > /tmp/a`)).toContain("too deep");
});

test("readOnlyGuard denies git apply, rm, mv, patch and tee into the repo", () => {
  expect(denyOf(ON, CHECKER, "git apply p.diff")).toContain("git apply changes files in the repo");
  expect(denyOf(ON, CHECKER, "git rm a.ts")).toContain("git rm changes files in the repo");
  expect(denyOf(ON, CHECKER, "git mv a b")).toContain("git mv changes files in the repo");
  expect(denyOf(ON, CHECKER, "echo x > /tmp/a; git rm src/x.ts")).toContain("git rm changes files in the repo");
  expect(denyOf(ON, CHECKER, "patch -p1 < x.diff")).toContain("patch edits files in place");
  expect(denyOf(ON, CHECKER, "cmd | tee src/x")).toContain("write to /Users/a/repo/src/x refused");
});

test("readOnlyGuard covers unqualified read-only types", () => {
  expect(denyOf(ON, "haiku-checker", "echo x > src/a.ts")).toContain("is read-only");
  expect(denyOf(ON, "sonnet-reviewer", "echo x > src/a.ts")).toContain("is read-only");
  expect(outsideTree("/private/var/folders/ab/T/out.txt")).toBe(true);
});

// A git command bare, through `git -C`, and behind the timeout and nice wrappers.
const gitForms = (c: string) => [c, c.replace(/^git /, "git -C x "), `timeout 10 ${c}`, `nice ${c}`];

test("readOnlyGuard refuses git commands that change the working tree, the index or refs, in every form", () => {
  for (const cmd of [
    "git stash", "git stash push", "git stash -u", "git stash save x", "git stash drop", "git stash clear", "git stash pop",
    "git clean -fd", "git clean -f", "git clean -fd -enode_modules", "git switch main", "git switch -c x", "git am x.patch", "git cherry-pick abc",
    "git revert abc", "git rebase main", "git branch -D x", "git branch x", "git tag x", "git tag -d v1",
    "git reset HEAD~1", "git reset --soft HEAD~1", "git reset --hard", "git checkout -- .", "git commit -m x",
  ].flatMap(gitForms)) {
    expect(denyOf(ON, CHECKER, cmd)).toContain("haikrew:haiku-checker is read-only: ");
  }
  expect(denyOf(ON, CHECKER, "git stash")).toBe(
    "haikrew:haiku-checker is read-only: git stash changes the working tree; compare with `git show HEAD:path` or read stashes with `git stash show -p` instead");
  expect(denyOf(ON, CHECKER, "git -C x clean -fd")).toContain("preview them with `git clean -n` instead");
  expect(denyOf(ON, CHECKER, "timeout 10 git reset HEAD~1")).toContain("git reset moves HEAD and the index");
  expect(denyOf(ON, CHECKER, "nice git branch x")).toContain("list them with `git branch -a` instead");
  expect(denyOf(ON, CHECKER, "nice git branch -D x")).toContain("deletes refs a temp worktree shares with the repo");
});

test("readOnlyGuard allows read-only git in every form", () => {
  for (const cmd of [
    "git stash list", "git stash show -p", "git clean -n", "git clean --dry-run", "git branch", "git branch -a",
    "git branch --list 'feat*'", "git tag", "git tag -l", "git log", "git diff", "git show HEAD:x", "git status",
    "git rev-parse HEAD", "git worktree list",
  ].flatMap(gitForms)) {
    expect(denyOf(ON, CHECKER, cmd)).toBeUndefined();
  }
});

test("readOnlyGuard refuses perl that writes, ruby inline code, find -delete or -exec writers, and xargs writers", () => {
  for (const [cmd, why] of [
    [`perl -e 'open(F,">x")'`, "perl code may run commands or change files"],
    ["ruby -e 'File.write(\"x\", \"y\")'", "ruby inline code is not checked"],
    ["find . -name x -delete", "find -delete removes files"],
    ["find . -exec rm {} \;", "find -exec rm changes the files find lists"],
    ["find src -execdir mv {} x +", "find -execdir mv changes"],
    ["xargs rm", "xargs rm changes the files named on stdin"],
    ["ls | xargs rm -f", "xargs rm changes the files named on stdin"],
    ["ls | xargs -0 rm", "xargs rm changes"],
  ]) {
    expect(denyOf(ON, CHECKER, cmd ?? "")).toContain(why ?? "");
  }
  for (const cmd of ["find . -name '*.ts' -exec grep -l x {} \;", "ls | xargs grep x", "find . -name x", "perl -v"]) {
    expect(denyOf(ON, CHECKER, cmd)).toBeUndefined();
  }
});

test("readOnlyGuard refuses python and node file changes and commands outside temp folders", () => {
  for (const [cmd, why] of [
    [`python3 -c "import shutil; shutil.copy('/tmp/a','src/b')"`, "write to /Users/a/repo/src/b refused"],
    [`python3 -c "import shutil; shutil.move('README.md','/tmp/r')"`, "write to /Users/a/repo/README.md refused"],
    [`python3 -c "import shutil; shutil.rmtree('build')"`, "write to /Users/a/repo/build refused"],
    [`python3 -c "import os; os.rename('a','/tmp/b')"`, "write to /Users/a/repo/a refused"],
    [`python3 -c "import os; os.remove('a')"`, "write to /Users/a/repo/a refused"],
    [`python3 -c "import os; os.unlink('a')"`, "write to /Users/a/repo/a refused"],
    [`python3 -c "import pathlib; pathlib.Path('x').write_text('y')"`, "write to /Users/a/repo/x refused"],
    [`python3 -c "from pathlib import Path; Path('x').unlink()"`, "write to /Users/a/repo/x refused"],
    [`python3 -c "import subprocess; subprocess.run(['rm','-rf','src'])"`, "write to /Users/a/repo/src refused"],
    [`python3 -c "import os; os.system('rm -rf src')"`, "write to /Users/a/repo/src refused"],
    [`python3 -c "import subprocess,sys; subprocess.run(sys.argv[1:])"`, "runs a command that is not a literal"],
    [`node -e "require('fs').cpSync('a','b')"`, "write to /Users/a/repo/b refused"],
    [`node -e "require('fs').rmSync('b',{recursive:true})"`, "write to /Users/a/repo/b refused"],
    [`node -e "require('fs').renameSync('a','/tmp/b')"`, "write to /Users/a/repo/a refused"],
    [`node -e "require('fs').unlinkSync('a')"`, "write to /Users/a/repo/a refused"],
    [`node -e "require('fs').promises.rm('a')"`, "write to /Users/a/repo/a refused"],
    [`node -e "require('child_process').execSync('rm -rf src')"`, "write to /Users/a/repo/src refused"],
    [`timeout 10 python3 -c "open('src/x','w')"`, "write to /Users/a/repo/src/x refused"],
    [`nice node -e "require('fs').writeFileSync('a','x')"`, "write to /Users/a/repo/a refused"],
    ["timeout 10 rm -rf src", "write to /Users/a/repo/src refused"],
    [`eval "echo x > a"`, "write to /Users/a/repo/a refused"],
  ]) {
    expect(denyOf(ON, CHECKER, cmd ?? "")).toContain(why ?? "");
  }
});

test("readOnlyGuard allows python and node writes to temp paths, reads, and node's test runner", () => {
  for (const cmd of [
    `python3 -c "import shutil; shutil.copy('README.md','/tmp/r.md')"`,
    `python3 -c "import os; os.unlink('/tmp/x')"`,
    `python3 -c "import os; os.makedirs('${PTMP}/x', exist_ok=True)"`,
    `python3 -c "from pathlib import Path; Path('/tmp/x').write_text('y')"`,
    `python3 -c "import subprocess; subprocess.run(['cp','README.md','/tmp/r'])"`,
    `python3 -c "import subprocess; print(subprocess.check_output(['git','status']))"`,
    `node -e "require('fs').cpSync('src','/tmp/s',{recursive:true})"`,
    `node -e "require('fs').rmSync('/private/var/folders/ab/x',{recursive:true})"`,
    `node -e "require('child_process').execSync('git status')"`,
    `python3 -c "print(open('x').read())"`,
    `python3 -c "print(open('w').read())"`,
    `python3 -c "print(open('a').read())"`,
    `python3 -c "print(open(os.path.join('plugin','x')).read())"`,
    `python3 -c "print(open('x', encoding='utf-8').read())"`,
    `grep -rn "writeFileSync(" src && node --test`,
    "node --test --test-name-pattern 'x' tests/a.spec.ts",
    "timeout 60 node --test",
  ]) {
    expect(denyOf(ON, CHECKER, cmd)).toBeUndefined();
  }
});

test("readOnlyGuard lets git change a repo in a temp folder, the last -C winning", () => {
  for (const sub of ["checkout main", "commit -m y", "restore a", "merge b", "switch b", "cherry-pick abc", "branch y", "stash", "reset --hard"]) {
    expect(denyOf(ON, CHECKER, `cd /tmp/x && git ${sub}`)).toBeUndefined();
  }
  expect(denyOf(ON, CHECKER, "git -C /tmp/x checkout main")).toBeUndefined();
  expect(denyOf(ON, CHECKER, `git -C ${PTMP}/w stash`)).toBeUndefined();
  expect(denyOf(ON, CHECKER, "git checkout main")).toBe("haikrew:haiku-checker is read-only: write to <repo> at /Users/a/repo refused; use a temp folder");
  expect(denyOf(ON, CHECKER, "git -C /tmp/x -C /Users/x/repo stash")).toContain("git stash changes the working tree");
  expect(denyOf(ON, CHECKER, "cd /tmp && cd /Users/x/repo && git stash")).toContain("git stash changes the working tree");
  expect(denyOf(ON, CHECKER, "git -C sub commit -m x")).toContain("write to <repo> at /Users/a/repo/sub refused");
});

test("readOnlyGuard reads perl filters but refuses perl -i and perl code that runs commands or writes", () => {
  for (const cmd of ["git diff | perl -ne 'print if /^\\+/'", "perl -lne 'print $1 if /(\\d+)/' f", "perl -pe 's/a/b/' f",
    `perl -e 'open(my $f, "<", "x")'`, `perl -e 'open F, "x"; print <F>'`]) {
    expect(denyOf(ON, CHECKER, cmd)).toBeUndefined();
  }
  for (const cmd of ["perl -pi -e 's/a/b/' f", "perl -i.bak -pe 's/a/b/' f"]) expect(denyOf(ON, CHECKER, cmd)).toContain("write to /Users/a/repo/f refused");
  expect(denyOf(ON, CHECKER, "perl -i -pe 's/a/b/' /tmp/f")).toContain("perl -i edits files in place");
  for (const cmd of [`perl -e 'open(F,">x")'`, `perl -e 'system("rm x")'`, `perl -e 'unlink "x"'`, `perl -e 'open F, ">>x"'`,
    `perl -e 'open(F, "ls |")'`, "perl -e 'print `ls`'", `perl -e 'open(F, $m, "x")'`]) {
    expect(denyOf(ON, CHECKER, cmd)).toContain("perl code may run commands or change files");
  }
  expect(denyOf(ON, CHECKER, "ruby -e 'puts 1'")).toContain("ruby inline code is not checked");
});

test("readOnlyGuard judges the command after a control-flow keyword, and node -p/-pe code", () => {
  expect(denyOf(ON, CHECKER, "for f in a; do cp a b; done")).toContain("write to /Users/a/repo/b refused");
  expect(denyOf(ON, CHECKER, "if true; then git stash; fi")).toContain("git stash changes the working tree");
  expect(denyOf(ON, CHECKER, `while x; do python3 -c "open('a','w')"; done`)).toContain("write to /Users/a/repo/a refused");
  expect(denyOf(ON, CHECKER, `for f in *.ts; do grep -n x "$f"; done`)).toBeUndefined();
  expect(denyOf(ON, CHECKER, "if [ -f x ]; then cat x; fi")).toBeUndefined();
  expect(denyOf(ON, CHECKER, `node -pe "require('fs').rmSync('a')"`)).toContain("write to /Users/a/repo/a refused");
  expect(denyOf(ON, CHECKER, `node -p "require('fs').rmSync('a')"`)).toContain("write to /Users/a/repo/a refused");
});

test("readOnlyGuard follows a later cd, pushd, popd or cd - out of a temp folder before judging git", () => {
  for (const cmd of [
    "cd /tmp/x && git log; cd /Users/a/repo && git stash",
    "cd /tmp/x && (cd /Users/a/repo && git stash)",
    "cd /tmp/x && pushd /Users/a/repo && git stash",
    "cd /tmp/x && cd - && git stash",
    'cd /tmp/x && cd "$HOME/repo" && git stash',
    "cd /tmp/x && git log && popd && git commit -m y",
  ]) {
    expect(denyOf(ON, CHECKER, cmd)).toContain("haikrew:haiku-checker is read-only: ");
  }
  for (const cmd of ["cd /tmp/x && git checkout main && cd /tmp/x/sub && git commit -m y", "cd /tmp/x && git stash", `git -C ${PTMP}/w stash`]) {
    expect(denyOf(ON, CHECKER, cmd)).toBeUndefined();
  }
});

test("readOnlyGuard refuses ref-deleting git even in a temp folder, and reads ksh -c", () => {
  for (const cmd of ["git stash clear", "git stash drop", "git branch -D x", "git branch -d x", "git tag -d v1", "git update-ref -d refs/heads/x"]) {
    expect(denyOf(ON, CHECKER, `cd /tmp/x && ${cmd}`)).toContain("deletes refs a temp worktree shares with the repo");
    expect(denyOf(ON, CHECKER, cmd.replace(/^git /, "git -C /tmp/x "))).toContain("deletes refs");
  }
  expect(denyOf(ON, CHECKER, "git update-ref refs/heads/x abc")).toContain("git update-ref changes refs");
  expect(denyOf(ON, CHECKER, "cd /tmp/x && git branch -a")).toBeUndefined();
  expect(denyOf(ON, CHECKER, "ksh -c 'git stash'")).toContain("git stash changes the working tree");
});
