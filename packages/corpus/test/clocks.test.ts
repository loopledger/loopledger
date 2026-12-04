import { describe, expect, it } from "vitest";
// REQ-CORPUS-007: the router clock engine — the four routing clocks (j_gate, t14, t7, t0) plus the
// hub SLA days, computed from the recovery window's opening time and the jurisdiction-derived lead
// times (docs/kickoff/SPEC-router.md, Clocks).
import { clocksFor } from "../src/index.js";

// The issue's reference window: T-0 opens 2026-11-16T06:00:00Z.
const WINDOW_START = "2026-11-16T06:00:00Z";

describe("clocksFor", () => {
  it("REQ-CORPUS-007: with no leadTimes, the SPEC-router defaults give the reference clocks", () => {
    expect(clocksFor(WINDOW_START)).toEqual({
      j_gate: "2026-10-17T06:00:00.000Z",
      t14: "2026-11-02T06:00:00.000Z",
      t7: "2026-11-09T06:00:00.000Z",
      t0: "2026-11-16T06:00:00.000Z",
      hub_sla_days: 30,
    });
  });

  it("REQ-CORPUS-007: jurisdiction lead times move only their own clocks; hub_sla_days keeps its default", () => {
    expect(clocksFor(WINDOW_START, { j_gate_days: 60, t14_days: 45, t7_days: 21 })).toEqual({
      j_gate: "2026-09-17T06:00:00.000Z",
      t14: "2026-10-02T06:00:00.000Z",
      t7: "2026-10-26T06:00:00.000Z",
      t0: "2026-11-16T06:00:00.000Z",
      hub_sla_days: 30,
    });
  });

  it("REQ-CORPUS-007: hub_sla_days passes through unchanged and never shifts the other clocks", () => {
    const clocks = clocksFor(WINDOW_START, { hub_sla_days: 45 });
    expect(clocks.hub_sla_days).toBe(45);
    expect(clocks.t14).toBe("2026-11-02T06:00:00.000Z");
    expect(clocks.j_gate).toBe("2026-10-17T06:00:00.000Z");
  });

  it("REQ-CORPUS-007: the result carries exactly the five fields the pipeline figures read, ISO with milliseconds and Z", () => {
    const clocks = clocksFor(WINDOW_START);
    expect(Object.keys(clocks).sort()).toEqual(["hub_sla_days", "j_gate", "t0", "t14", "t7"]);
    expect(clocks.hub_sla_days).toEqual(expect.any(Number));
    for (const instant of [clocks.j_gate, clocks.t14, clocks.t7, clocks.t0]) {
      expect(instant).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    }
    // T-0 normalises a milliseconds-less instant: the same moment, re-formatted.
    expect(clocks.t0).toBe("2026-11-16T06:00:00.000Z");
  });

  it("REQ-CORPUS-007: an unparseable windowStart throws, naming the field", () => {
    expect(() => clocksFor("not-an-instant")).toThrow(/windowStart/);
    expect(() => clocksFor("")).toThrow(/windowStart/);
  });

  it("REQ-CORPUS-007: a lead time that is 0, fractional or negative throws, naming the field", () => {
    for (const bad of [0, 1.5, -14]) {
      for (const field of ["j_gate_days", "t14_days", "t7_days", "hub_sla_days"] as const) {
        expect(() => clocksFor(WINDOW_START, { [field]: bad }), `${field} = ${bad}`).toThrow(new RegExp(field));
      }
    }
  });

  it("REQ-CORPUS-007: out-of-order lead times throw, naming the offending field", () => {
    // t7_days equal to t14_days — a cutoff cannot sit at or past a later ladder step.
    expect(() => clocksFor(WINDOW_START, { t14_days: 14, t7_days: 14 })).toThrow(/t14_days/);
    expect(() => clocksFor(WINDOW_START, { t14_days: 7, t7_days: 14 })).toThrow(/t14_days/);
    expect(() => clocksFor(WINDOW_START, { j_gate_days: 14, t14_days: 14 })).toThrow(/j_gate_days/);
    expect(() => clocksFor(WINDOW_START, { j_gate_days: 10, t14_days: 14, t7_days: 7 })).toThrow(/j_gate_days/);
  });
});
