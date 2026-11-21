/**
 * HaiKrew settings for the mod, as pure functions over the stored settings object. The mod keeps settings only in
 * $.store under the name "settings"; the hooks module and the pane read and write it through the mods API.
 * Values come from schema.ts, so the mod and the CLI agree on defaults and limits.
 */
import { SCHEMA, defaults, validate } from "../schema.ts";
import type { Settings, Value } from "../schema.ts";
import { isObject } from "./api.ts";

/** Settings from the stored object merged over defaults. Null and invalid values keep defaults. */
export function settingsFrom(stored: unknown): Settings {
  const out = defaults();
  if (!isObject(stored)) return out;
  for (const [section, values] of Object.entries(stored)) {
    if (!isObject(values)) continue;
    for (const [field, value] of Object.entries(values)) {
      if (validate(section, field, value) === null) out[section][field] = Array.isArray(value) ? [...value] : value as Value;
    }
  }
  return out;
}

/** Error messages for {section: {field: value}} changes the schema rejects. Empty when all are valid. */
export function checkChanges(changes: Record<string, Record<string, unknown>>): string[] {
  const errors: string[] = [];
  for (const [section, values] of Object.entries(changes)) {
    if (!Object.hasOwn(SCHEMA, section)) {
      errors.push(`unknown section ${section}`);
      continue;
    }
    if (!isObject(values)) {
      errors.push(`${section}: expected an object of settings`);
      continue;
    }
    for (const [field, value] of Object.entries(values)) {
      const error = validate(section, field, value);
      if (error) errors.push(`${section}.${field}: ${error}`);
    }
  }
  return errors;
}

/** `current` with the changes applied over it, without mutating `current`. Call checkChanges first. */
export function mergeChanges(current: Settings, changes: Record<string, Record<string, unknown>>): Settings {
  const next: Settings = { ...current };
  for (const [section, values] of Object.entries(changes)) {
    if (!Object.hasOwn(next, section) || !isObject(values)) continue;
    const copy: Record<string, Value> = { ...next[section] };
    for (const [field, value] of Object.entries(values)) copy[field] = Array.isArray(value) ? [...value] : value as Value;
    next[section] = copy;
  }
  return next;
}
