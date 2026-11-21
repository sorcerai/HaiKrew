/**
 * Display names reserved for the session. A name is kept after its agent leaves the roster, because review packets
 * and verdicts are keyed by it; a second agent that asks for a taken name gets "II", "III"...
 */
import { NAMES, normName } from "./names.ts";

// Normalised name -> the id of the agent that holds it.
const reserved = new Map<string, string>();

const ROMAN = ["II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X"];
const keyOf = (name: string): string => normName(name) || name.toLowerCase();

/** `base` for agent `id`, or `base II`, `base III`... when another agent had it this session. The name is reserved. */
export function claimName(id: string, base: string): string {
  const root = base.replace(/ II$/, "");
  let name = base;
  for (let n = base === root ? 0 : 1; reserved.has(keyOf(name)) && reserved.get(keyOf(name)) !== id; n++) {
    name = `${root} ${ROMAN[n] ?? n + 2}`;
  }
  reserved.set(keyOf(name), id);
  return name;
}

/** Give back `name` if `id` holds it (a picked name replaced by the spawn's own tag). */
export function releaseName(id: string, name: string): void {
  const k = keyOf(name);
  if (reserved.get(k) === id) reserved.delete(k);
}

/** The picker names already reserved, for pickName's taken set. */
export function takenNames(): Set<string> {
  return new Set(NAMES.filter((n) => reserved.has(keyOf(n))));
}

/** Forget every reservation (tests, and resetCrew). */
export function resetNames(): void {
  reserved.clear();
}
