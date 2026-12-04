import { describe, expect, it } from "vitest";
// Type-only import of the planner's real PlanLine (packages/drill), by relative path: the workspace
// links @loopledger/drill only into its dependents, and corpus's package.json must stay unchanged —
// a type-only import adds no runtime or manifest dependency.
import type { PlanLine } from "../../drill/src/plan.js";
import { windowSizing } from "../src/index.js";

// Inline fixtures only — no new data files. The "unknown" revision label is the planner's
// UNKNOWN_REVISION (packages/drill): its labor arrives already conservative as the slowest known
// revision, so window sizing groups it like any other label.
const line = (asset_id: string, revision: string, est_labor_min: number) => ({ asset_id, revision, est_labor_min });

const MIXED = [
  line("a-1", "v2", 120),
  line("a-2", "v1", 90),
  line("a-3", "v2", 150),
  line("a-4", "unknown", 200),
];

describe("windowSizing", () => {
  it("REQ-CORPUS-006: a mixed plan sums labor, breaks it down by revision in first-seen order, and is feasible under covering capacity", () => {
    expect(windowSizing(MIXED, 2, 300)).toEqual({
      needed_min: 560,
      capacity_min: 600,
      shortfall_min: 0,
      feasible: true,
      by_revision: [
        { revision: "v2", assets: 2, labor_min: 270 },
        { revision: "v1", assets: 1, labor_min: 90 },
        { revision: "unknown", assets: 1, labor_min: 200 },
      ],
    });
  });

  it("REQ-CORPUS-006: one crew fewer makes the window infeasible with the exact shortfall", () => {
    const result = windowSizing(MIXED, 1, 300);
    expect(result.feasible).toBe(false);
    expect(result.needed_min).toBe(560);
    expect(result.capacity_min).toBe(300);
    expect(result.shortfall_min).toBe(260);
  });

  it("REQ-CORPUS-006: capacity exactly equal to needed labor is feasible with zero shortfall", () => {
    const result = windowSizing(MIXED, 1, 560);
    expect(result.feasible).toBe(true);
    expect(result.shortfall_min).toBe(0);
    expect(result.capacity_min).toBe(560);
  });

  it("REQ-CORPUS-006: empty lines need no labor and are feasible", () => {
    expect(windowSizing([], 3, 480)).toEqual({
      needed_min: 0,
      capacity_min: 1440,
      shortfall_min: 0,
      feasible: true,
      by_revision: [],
    });
  });

  it("REQ-CORPUS-006: a non-positive-integer or negative crew count throws", () => {
    for (const crews of [0, 1.5, -2]) {
      expect(() => windowSizing(MIXED, crews, 300)).toThrow(Error);
      expect(() => windowSizing([], crews, 300)).toThrow(Error);
    }
  });

  it("REQ-CORPUS-006: a non-positive or non-finite work-minutes figure throws", () => {
    for (const workMinutesPerCrew of [0, Infinity]) {
      expect(() => windowSizing(MIXED, 2, workMinutesPerCrew)).toThrow(Error);
      expect(() => windowSizing([], 2, workMinutesPerCrew)).toThrow(Error);
    }
  });

  it("REQ-CORPUS-006: a negative or NaN labor estimate throws", () => {
    expect(() => windowSizing([line("a-1", "v1", -10)], 2, 300)).toThrow(Error);
    expect(() => windowSizing([line("a-1", "v1", NaN)], 2, 300)).toThrow(Error);
  });

  it("REQ-CORPUS-006: a planner PlanLine[] assigns to the structural parameter", () => {
    const planLines: PlanLine[] = [
      { asset_id: "a-1", revision: "v2", method: "intact", est_labor_min: 120, basis: { kind: "declared" } },
      { asset_id: "a-2", revision: "unknown", method: "intact", est_labor_min: 200, basis: { kind: "slowest_known_revision", from: "v1" } },
    ];
    const result = windowSizing(planLines, 1, 320);
    expect(result.feasible).toBe(true);
    expect(result.needed_min).toBe(320);
    expect(result.by_revision).toEqual([
      { revision: "v2", assets: 1, labor_min: 120 },
      { revision: "unknown", assets: 1, labor_min: 200 },
    ]);
  });
});
