// J-gate router clocks (docs/kickoff/SPEC-router.md, Clocks: "T-values are jurisdiction-derived,
// not global constants"): from the recovery window's opening time (T-0) and the jurisdiction-derived
// lead times, compute the four routing clocks — j_gate, t14, t7, t0 — and carry hub_sla_days, in the
// shape the J-gate's gate_passed payload writes under inputs_snapshot.clocks (apps/server
// pipeline-figures.ts `Clocks`: ISO strings with milliseconds and Z, hub_sla_days a number).
//
// A cutoff can only move routes down the ladder, never the window to the right (SPEC-router design
// rule), so lead times must be strictly decreasing: j_gate_days > t14_days > t7_days > 0. Impossible
// inputs — an unparseable windowStart, a lead time that is not a positive integer, lead times out of
// order — are programmer error and throw, naming the offending field.
//
// Pure: the window's opening time and lead times are passed in (the corpus carries no lead-time
// field yet), nothing is read from disk, no event is written (same separation as preflight and
// windowSizing).

/** Jurisdiction-derived lead times, in whole 24-hour UTC days before the window's T-0. */
export interface LeadTimes {
  /** J-gate cutoff before T-0 (SPEC-router default 30). */
  j_gate_days?: number;
  /** T-14 catalog/passport freeze before T-0 (default 14). */
  t14_days?: number;
  /** T-7 route-confirm cutoff before T-0 (default 7). */
  t7_days?: number;
  /** Hub SLA after T-0 (default 30). */
  hub_sla_days?: number;
}

/** The four routing clocks plus the hub SLA; field names and formats match pipeline-figures' Clocks. */
export interface Clocks {
  /** J-gate cutoff instant. */
  j_gate: string;
  /** T-14 freeze instant. */
  t14: string;
  /** T-7 route-confirm cutoff instant. */
  t7: string;
  /** T-0 — the window's opening time, normalised to ISO with milliseconds and Z. */
  t0: string;
  /** Staged assets must reach final disposition this many days after T-0. */
  hub_sla_days: number;
}

// SPEC-router.md defaults, applied to any lead time the caller does not give.
const LEAD_TIME_DEFAULTS = { j_gate_days: 30, t14_days: 14, t7_days: 7, hub_sla_days: 30 } as const;

const DAY_MS = 24 * 60 * 60 * 1000;

type LeadTimeField = keyof typeof LEAD_TIME_DEFAULTS;

export const clocksFor = (windowStart: string, leadTimes?: LeadTimes): Clocks => {
  const t0_ms = Date.parse(windowStart);
  if (Number.isNaN(t0_ms)) throw new Error(`windowStart is not a parseable ISO 8601 instant: ${JSON.stringify(windowStart)}`);

  const lead = (field: LeadTimeField): number => {
    const days = leadTimes?.[field] ?? LEAD_TIME_DEFAULTS[field];
    if (!Number.isInteger(days) || days <= 0) throw new Error(`${field} must be a positive integer number of days, got ${days}`);
    return days;
  };
  const j_gate_days = lead("j_gate_days");
  const t14_days = lead("t14_days");
  const t7_days = lead("t7_days");
  const hub_sla_days = lead("hub_sla_days");

  if (j_gate_days <= t14_days) throw new Error(`j_gate_days (${j_gate_days}) must be greater than t14_days (${t14_days})`);
  if (t14_days <= t7_days) throw new Error(`t14_days (${t14_days}) must be greater than t7_days (${t7_days})`);

  // Date.prototype.toISOString is exactly the required format: milliseconds and Z.
  const iso = (ms: number): string => new Date(ms).toISOString();
  return {
    j_gate: iso(t0_ms - j_gate_days * DAY_MS),
    t14: iso(t0_ms - t14_days * DAY_MS),
    t7: iso(t0_ms - t7_days * DAY_MS),
    t0: iso(t0_ms),
    hub_sla_days,
  };
};
