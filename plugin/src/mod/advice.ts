/**
 * Rules the pane offers from the ledger, both ways: a job that keeps failing on a model is sent one model up, and
 * a job a stronger model passes nearly every time is offered one model down, where the token savings are. Only
 * tagged jobs are judged (the gate reads tags, so an inferred job could never match a rule), and only judged runs
 * (pass or fail) count, so runs with no verdict never sway a suggestion. Writes nothing. Pure.
 */
import { summary } from "./ledger.ts";
import type { KeyStats, LedgerState } from "./ledger.ts";

/** A rule the pane offers, the line that explains it, which way it moves, and the rule it would replace, if any. */
export type Suggestion = { rule: string; text: string; kind: "up" | "down"; replaces?: string };

const UP_MIN_RUNS = 4;
const UP_PASS_BELOW = 0.6;
const DOWN_MIN_RUNS = 8;
const DOWN_PASS_FROM = 0.9;
const ORDER = ["haiku", "sonnet", "opus"];

/** 'haiku', 'sonnet' or 'opus' when the model name contains one, else ''. */
export function family(model: string): string {
  return ORDER.find((f) => model.toLowerCase().includes(f)) ?? "";
}

function capitalize(word: string): string {
  return word.charAt(0).toUpperCase() + word.slice(1);
}

/** The selector a group's rule would use: job, and language when known. */
function selectorOf(job: string, lang: string): string {
  return "job:" + job + (lang && lang !== "unknown" ? "+lang:" + lang : "");
}

/** "implement rust on Haiku", the group as words. */
function groupWords(job: string, lang: string, fam: string): string {
  return job + " " + (lang && lang !== "unknown" ? lang + " " : "") + "on " + capitalize(fam);
}

/**
 * Suggestions for the ledger under the current rules. Up: a tagged group with four or more judged runs passing under
 * 60% on Haiku or Sonnet, when no rule has its selector yet. Down: a tagged group with eight or more judged runs
 * passing 90% or more on Sonnet or Opus, unless the model below has four or more judged runs of the same job passing
 * under 60%; it replaces the rule with that selector when there is one.
 */
export function suggestions(state: LedgerState, rules: string[], allowOpus = true): Suggestion[] {
  const groups = summary(state).by_key;
  const merged = new Map<string, { fam: string; job: string; lang: string; judged: number; passes: number }>();
  for (const g of groups) {
    const job = String(g.job);
    const rawLang = String(g.lang);
    const lang = rawLang === "unknown" ? "" : rawLang;
    const fam = family(String(g.model));
    if (job === "" || job === "unknown" || job.startsWith("~") || fam === "") continue;
    const judged = Number(g.judged);
    const key = JSON.stringify([fam, job, lang]);
    const acc = merged.get(key) ?? { fam, job, lang, judged: 0, passes: 0 };
    acc.judged += judged;
    acc.passes += Number(g.pass_rate) * judged;
    merged.set(key, acc);
  }
  const agg = [...merged.values()];
  const out: Suggestion[] = [];
  const ruleFor = (selector: string): string | undefined => rules.find((r) => r.slice(0, r.lastIndexOf("=")) === selector);
  const poorBelow = (g: { job: string; lang: string }, fam: string): boolean => agg.some((o) => o.job === g.job && o.lang === g.lang &&
    o.fam === fam && o.judged >= UP_MIN_RUNS && (o.passes / o.judged) < UP_PASS_BELOW);
  for (const g of agg) {
    if (g.judged === 0) continue;
    const passRate = g.passes / g.judged;
    const at = ORDER.indexOf(g.fam);
    const pct = Math.round(passRate * 100);
    const selector = selectorOf(g.job, g.lang);
    if (g.judged >= UP_MIN_RUNS && passRate < UP_PASS_BELOW && at < ORDER.length - 1 && !ruleFor(selector)) {
      const target = ORDER[at + 1];
      if (target === "opus" && !allowOpus) continue;
      out.push({ kind: "up", rule: selector + "=" + target, text: groupWords(g.job, g.lang, g.fam) + " passed " + pct + "% of " + g.judged + " judged runs" });
    } else if (g.judged >= DOWN_MIN_RUNS && passRate >= DOWN_PASS_FROM && at > 0 && !poorBelow(g, ORDER[at - 1])) {
      const lower = ORDER[at - 1];
      const current = ruleFor(selector);
      if (current && current.slice(current.lastIndexOf("=") + 1).split("@")[0] === lower) continue;
      const effort = current && current.includes("@") ? current.slice(current.lastIndexOf("@")) : "";
      out.push({ kind: "down", rule: selector + "=" + lower + effort, replaces: current,
        text: groupWords(g.job, g.lang, g.fam) + " passed " + pct + "% of " + g.judged + " judged runs; " + capitalize(lower) + " might do and costs less" });
    }
  }
  return out;
}
