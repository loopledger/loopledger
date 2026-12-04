// J-gate window sizing (docs/kickoff/SPEC-router.md, J-gate: "Also sizes the window… An infeasible
// window is a scoping warning here, before anything is committed"): the plan's per-asset removal
// labor is summed against crews × allowed work minutes per crew. An infeasible window is returned
// as data (`feasible: false` with the shortfall) — a scoping warning, never an error and never
// silently dropped. Impossible inputs (a non-positive-integer crew count, a non-positive-finite
// work-minutes figure, a negative or non-finite labor estimate) are programmer error and throw.
//
// Lines are typed structurally — only the three fields this function reads — so a planner
// PlanLine[] (packages/drill) assigns directly without corpus gaining a workspace dependency.
// Revision labels are treated opaquely and grouped; labor arriving under the planner's "unknown"
// label is already the conservative slowest-known-revision figure, so no revision intelligence
// lives here.

/** One plan line's removal labor; a planner PlanLine assigns to this (extra fields are legal). */
export interface WindowLine {
  asset_id: string;
  revision: string;
  est_labor_min: number;
}

/** Labor and asset count for one revision, in first-seen order. */
export interface RevisionLabor {
  revision: string;
  assets: number;
  labor_min: number;
}

export interface WindowSizingResult {
  /** Σ est_labor_min across all lines. */
  needed_min: number;
  /** crews × workMinutesPerCrew. */
  capacity_min: number;
  /** max(0, needed_min − capacity_min); zero when feasible. */
  shortfall_min: number;
  /** Whether capacity covers the needed labor — the J-gate's verdict; false is a warning, not an error. */
  feasible: boolean;
  /** One entry per distinct revision, in first-seen order. */
  by_revision: RevisionLabor[];
}

// Pure: lines, crews and minutes are passed in, nothing is read from disk (same separation as
// preflight). A Map accumulates by_revision — insertion order gives first-seen order, and no
// revision label can collide with a prototype key the way a plain object would.
export const windowSizing = (lines: readonly WindowLine[], crews: number, workMinutesPerCrew: number): WindowSizingResult => {
  if (!Number.isInteger(crews) || crews <= 0) throw new Error(`crews must be a positive integer, got ${crews}`);
  if (!Number.isFinite(workMinutesPerCrew) || workMinutesPerCrew <= 0)
    throw new Error(`workMinutesPerCrew must be a positive finite number, got ${workMinutesPerCrew}`);
  for (const line of lines)
    if (!Number.isFinite(line.est_labor_min) || line.est_labor_min < 0)
      throw new Error(`est_labor_min for asset ${line.asset_id} must be a non-negative finite number, got ${line.est_labor_min}`);

  const capacity_min = crews * workMinutesPerCrew;
  const byRevision = new Map<string, { assets: number; labor_min: number }>();
  let needed_min = 0;
  for (const line of lines) {
    needed_min += line.est_labor_min;
    const acc = byRevision.get(line.revision) ?? { assets: 0, labor_min: 0 };
    acc.assets += 1;
    acc.labor_min += line.est_labor_min;
    byRevision.set(line.revision, acc);
  }
  return {
    needed_min,
    capacity_min,
    shortfall_min: Math.max(0, needed_min - capacity_min),
    feasible: needed_min <= capacity_min,
    by_revision: [...byRevision].map(([revision, { assets, labor_min }]) => ({ revision, assets, labor_min })),
  };
};
