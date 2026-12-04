import { describe, expect, it } from "vitest";
import { CATEGORIES, loadCorpus, needsReview, preflight, type CorpusEntry, type PreflightItem } from "../src/index.js";

// Inline fixtures only — no new data files. Fields not under test mirror the shipped Chicago shape.
const entry = (overrides: Partial<CorpusEntry>): CorpusEntry => ({
  jurisdiction: "Chicago",
  category: "flow_control",
  rule: "A rule.",
  effective_from: null,
  pinpoint_citation: null,
  confidence: "low",
  extracted_by: "someone",
  verified_by: "counsel",
  status: "verified",
  ...overrides,
});

const verdictFor = (category: PreflightItem["category"], entries: CorpusEntry[], onDate = "2026-06-01"): PreflightItem["verdict"] =>
  preflight(entries, onDate).find((i) => i.category === category)!.verdict;

describe("preflight", () => {
  it("REQ-CORPUS-005: chicago corpus is all drafts, so every category needs review", () => {
    const items = preflight(loadCorpus("chicago"), "2026-06-01");
    expect(items.map((i) => i.category)).toEqual([...CATEGORIES]);
    for (const item of items) {
      expect(item.verdict).toBe("unverified");
      expect(needsReview(item)).toBe(true);
    }
  });

  it("REQ-CORPUS-005: a verified entry in force gives rule_in_force", () => {
    expect(verdictFor("flow_control", [entry({})])).toBe("rule_in_force");
  });

  it("REQ-CORPUS-005: a verified entry effective after onDate gives unverified", () => {
    expect(verdictFor("flow_control", [entry({ effective_from: "2026-06-02" })])).toBe("unverified");
  });

  it("REQ-CORPUS-005: an active entry with effective_from null is in force", () => {
    expect(verdictFor("flow_control", [entry({ status: "active", effective_from: null })])).toBe("rule_in_force");
  });

  it("REQ-CORPUS-005: effective_from equal to onDate is in force (same-day boundary)", () => {
    expect(verdictFor("flow_control", [entry({ effective_from: "2026-06-01" })])).toBe("rule_in_force");
  });

  it("REQ-CORPUS-005: a lone superseded entry is ignored, so the category has no rule", () => {
    expect(verdictFor("flow_control", [entry({ status: "superseded" })])).toBe("no_rule");
  });

  it("REQ-CORPUS-005: a category with no entry gives no_rule", () => {
    expect(verdictFor("hub_siting", [entry({})])).toBe("no_rule");
  });

  it("REQ-CORPUS-005: a non-conforming effective_from counts as not in force", () => {
    expect(verdictFor("flow_control", [entry({ effective_from: "not-a-date" })])).toBe("unverified");
  });

  it("REQ-CORPUS-005: an unknown status falls to unverified, never clear", () => {
    const unknown = entry({}) as CorpusEntry;
    (unknown as { status: string }).status = "pending_review";
    expect(verdictFor("flow_control", [unknown])).toBe("unverified");
  });

  it("REQ-CORPUS-005: a mixed category lists only its in-force entries", () => {
    const inForce = entry({ rule: "In force." });
    const draft = entry({ rule: "Draft.", status: "draft", verified_by: undefined });
    const item = preflight([inForce, draft], "2026-06-01").find((i) => i.category === "flow_control")!;
    expect(item.verdict).toBe("rule_in_force");
    expect(item.rules).toHaveLength(1);
    expect(item.rules[0]!.rule).toBe("In force.");
  });

  it("REQ-CORPUS-005: listed rules copy the entry fields verbatim", () => {
    const source = entry({
      rule: "The rule text.",
      pinpoint_citation: "MCC 7-28-040",
      confidence: "high",
      effective_from: "2026-01-01",
      status: "active",
    });
    const item = preflight([source], "2026-06-01").find((i) => i.category === "flow_control")!;
    expect(item.rules[0]).toEqual({
      rule: "The rule text.",
      pinpoint_citation: "MCC 7-28-040",
      confidence: "high",
      effective_from: "2026-01-01",
      status: "active",
    });
  });
});
