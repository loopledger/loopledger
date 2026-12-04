import { beforeAll, describe, expect, it } from "vitest";
import type { EventRow } from "@loopledger/ports";
import { requiredSigners } from "@loopledger/spec";
import type { EventType } from "@loopledger/spec";
import { MASS_BALANCE_TOLERANCE, attributeDifference, clusterRollup, compareWithSuccessor, featurePerformance, plan, revisionPerformance } from "../src/index";
import type { CatalogRevision, ClusterRollupEntry, Figure, PlanAsset, PlanLine, RevisionRow } from "../src/index";
import { loadFixture } from "../fixtures/index";
import type { Fixture } from "../fixtures/index";
import type { Ledger } from "@loopledger/ledger";

let fixture: Fixture;
let ledger: Ledger;
let events: EventRow[];
let held: EventRow[];
let rows: RevisionRow[];

beforeAll(async () => {
  ({ fixture, ledger } = await loadFixture());
  events = await ledger.projection(fixture.tenant);
  held = await ledger.pending(fixture.tenant);
  rows = revisionPerformance(events, fixture.catalog, { pending: held });
});

const row = (revision: string, band = "pooled") => rows.find((r) => r.revision === revision && r.band === band)!;
/** The G4 and G5 catalog revisions, which are versions 2 and 3 of BTH-2S. */
const rev = (label: string): CatalogRevision => fixture.catalog.find((c) => c.label === label)!;

/** Every figure under a value: an object with a basis, a leakage and sources. */
const figures = (value: unknown): Figure[] => {
  if (value === null || typeof value !== "object") return [];
  const o = value as Record<string, unknown>;
  if ("basis" in o && "sources" in o) return [o as unknown as Figure];
  return Object.values(o).flatMap(figures);
};

describe("REQ-DRILL-001 G5 beats G4 within a life band and the pooled comparison overstates it", () => {
  it("loads signed fixture events with G4 deliberately older than G5", () => {
    const life = (rev: string) => fixture.assets.filter((a) => a.revision === rev && a.kind === "recovered").map((a) => a.life_used_pct!);
    const mean = (xs: number[]) => xs.reduce((s, x) => s + x, 0) / xs.length;
    expect(mean(life("G4"))).toBeGreaterThan(mean(life("G5")) + 30);
    expect(fixture.events.filter((e) => e.event_type === "removed" && e.asset_ids[0] !== undefined).length).toBeGreaterThanOrEqual(26);
  });

  it("is faster and diverts more in the shared 50-75 band, G4 against its successor G5", () => {
    const g4 = row("G4", "50-75");
    const g5 = row("G5", "50-75");
    expect(g5.removal.intact!.p50.value!).toBeLessThan(g4.removal.intact!.p50.value!);
    expect(g5.diversion_pct.value!).toBeGreaterThan(g4.diversion_pct.value!);

    const cmp = compareWithSuccessor(rows, fixture.catalog, rev("G4"));
    expect(cmp.successor).toBe("G5");
    expect(cmp.bands.map((b) => b.band)).toEqual(["50-75"]);
    expect(cmp.within_band.labor_gap_min!).toBeGreaterThan(0);
    expect(cmp.within_band.diversion_gap_pct!).toBeGreaterThan(0);
  });

  it("shows the pooled gap larger than the within-band gap on both measures", () => {
    const cmp = compareWithSuccessor(rows, fixture.catalog, rev("G4"));
    expect(cmp.pooled.labor_gap_min!).toBeGreaterThan(cmp.within_band.labor_gap_min!);
    expect(cmp.pooled.diversion_gap_pct!).toBeGreaterThan(cmp.within_band.diversion_gap_pct!);
    expect(cmp.overstatement.labor_min!).toBeGreaterThan(5);
    expect(cmp.overstatement.diversion_pct!).toBeGreaterThan(2);
  });

  it("refuses a comparison with no successor revision", () => {
    expect(() => compareWithSuccessor(rows, fixture.catalog, rev("G5"))).toThrow(/no revision/);
  });
});

describe("REQ-DRILL-002 feature performance attributes the difference to the bonded joint", () => {
  it("folds outcomes by joint type and material pair: bonded comes apart badly, screwed and bolted cleanly", () => {
    const features = featurePerformance(events, fixture.catalog);
    const find = (type: string, a: string, b: string) => features.find((f) => f.joint_type === type && f.materials.join("+") === `${a}+${b}`)!;
    const bonded = find("bonded", "plywood", "vinyl");
    const screwed = find("screwed", "plywood", "vinyl");
    const bolted = find("bolted", "plywood", "steel");
    expect(bonded.revisions).toEqual(["G4"]);
    expect(screwed.revisions).toEqual(["G5"]);
    expect(bolted.revisions).toEqual(["G4", "G5"]);
    expect(bonded.clean_rate.value).toBe(0);
    expect(screwed.clean_rate.value).toBe(1);
    expect(bonded.labor_p50.value!).toBeGreaterThan(screwed.labor_p50.value! * 3);
  });

  it("puts the largest share of the labor difference on the bonded joint and none on the bolted ones", () => {
    const shares = attributeDifference(events, fixture.catalog, rev("G4"), rev("G5"));
    expect(shares[0]!.joint_type).toBe("bonded");
    expect(shares[0]!.share).toBeGreaterThan(0.5);
    for (const s of shares.filter((x) => x.joint_type === "bolted")) expect(s.difference_min).toBe(0);
  });
});

describe("REQ-DRILL-009 performance reads the signed joint snapshot, and a later revision change does not move an outcome", () => {
  /** The events as if one G4 asset were later claimed to be a G5: its `asset_born` names G5, its signed outcomes are untouched. */
  const moved = (): { events: EventRow[]; asset_id: string } => {
    const asset_id = fixture.assets.find((a) => a.revision === "G4" && a.kind === "recovered")!.asset_id;
    const g5 = rev("G5");
    const ref = { manufacturer: { party_id: g5.manufacturer }, model_reference: g5.model_reference, version: g5.version };
    return {
      asset_id,
      events: events.map((e) => (e.event_type === "asset_born" && e.asset_ids[0] === asset_id ? { ...e, payload: { ...e.payload, catalog_ref: ref, revision: { basis: "declared", label: "G5" } } } : e)),
    };
  };
  const shape = (rows: ReturnType<typeof featurePerformance>) => rows.map((f) => ({ type: f.joint_type, materials: f.materials, n: f.n, outcomes: f.outcomes }));

  it("keeps a signed bonded outcome under bonded in the feature rows after the asset's revision moves to G5", () => {
    const { events: after, asset_id } = moved();
    expect(row("G4").assets_removed).toBeGreaterThan(revisionPerformance(after, fixture.catalog).find((r) => r.revision === "G4" && r.band === "pooled")!.assets_removed);
    expect(shape(featurePerformance(after, fixture.catalog))).toEqual(shape(featurePerformance(events, fixture.catalog)));
    const bonded = featurePerformance(after, fixture.catalog).find((f) => f.joint_type === "bonded")!;
    const removed = events.find((e) => e.event_type === "removed" && e.asset_ids[0] === asset_id)!;
    expect(bonded.clean_rate.sources).toContain(removed.event_id);
  });

  it("keeps the labor of that outcome on the bonded joint in the attribution", () => {
    const { events: after } = moved();
    const bonded = attributeDifference(after, fixture.catalog, rev("G4"), rev("G5")).find((s) => s.joint_type === "bonded")!;
    expect(bonded.faster_min_per_asset).toBeGreaterThan(0);
    // The moved asset adds no screwed labor: its mean per asset only falls as the G5 group grows by one.
    const screwed = (list: ReturnType<typeof attributeDifference>) => list.find((s) => s.joint_type === "screwed")!.faster_min_per_asset;
    expect(screwed(attributeDifference(after, fixture.catalog, rev("G4"), rev("G5")))).toBeLessThan(screwed(attributeDifference(events, fixture.catalog, rev("G4"), rev("G5"))));
  });

  it("does not pool j-3 bonded with j-3 screwed in a revision row", () => {
    const { events: after } = moved();
    const pooled = revisionPerformance(after, fixture.catalog).find((r) => r.revision === "G5" && r.band === "pooled")!;
    const j3 = pooled.joints.filter((j) => j.joint_id === "j-3");
    expect(j3.map((j) => j.joint_type).sort()).toEqual(["bonded", "screwed"]);
  });
});

describe("REQ-DRILL-003 a mixed G4/G5 event plans each asset by its own revision", () => {
  const asset = (n: number, label?: string, method?: "intact" | "destructive"): PlanAsset => ({
    asset_id: `ast_${n}`,
    manufacturer: rev("G4").manufacturer,
    model_reference: "BTH-2S",
    ...(label === undefined ? {} : { version: rev(label).version }),
    ...(method === undefined ? {} : { method }),
  });

  it("times G4 and G5 assets from their own measured cohorts", () => {
    const lines = plan([asset(1, "G4"), asset(2, "G5")], fixture.catalog, rows);
    expect(lines.map((l) => l.revision)).toEqual(["G4", "G5"]);
    expect(lines[0]!.est_labor_min).toBe(row("G4").removal.intact!.p50.value);
    expect(lines[1]!.est_labor_min).toBe(row("G5").removal.intact!.p50.value);
    expect(lines[0]!.est_labor_min).toBeGreaterThan(lines[1]!.est_labor_min);
    expect(lines[0]!.basis).toEqual({ kind: "measured", n: 12 });
    expect(lines[1]!.basis).toEqual({ kind: "measured", n: 12 });
  });

  it("uses the declared figure below n of 10 per revision per method", () => {
    const [destructive] = plan([asset(1, "G4", "destructive")], fixture.catalog, rows);
    expect(destructive).toMatchObject({ method: "destructive", est_labor_min: 30, basis: { kind: "declared" } });
    const small = plan([asset(1, "G4"), asset(2, "G5")], fixture.catalog, rows, 13);
    expect(small.map((l) => [l.est_labor_min, l.basis.kind])).toEqual([[70, "declared"], [40, "declared"]]);
  });

  it("plans an unknown-revision asset as the slowest known revision", () => {
    const [line] = plan([asset(3)], fixture.catalog, rows);
    expect(line).toMatchObject({ revision: "unknown", basis: { kind: "slowest_known_revision", from: "G4" } });
    expect(line!.est_labor_min).toBe(row("G4").removal.intact!.p50.value);
    const [declared] = plan([asset(3)], fixture.catalog, rows, 99);
    expect(declared).toMatchObject({ est_labor_min: 70, basis: { kind: "slowest_known_revision", from: "G4" } });
  });

  it("carries the asset's cluster into the line, and omits the key entirely when the asset has none", () => {
    const [clustered] = plan([{ ...asset(1, "G4"), cluster: "dining-room-north" }], fixture.catalog, rows);
    expect(clustered).toMatchObject({ cluster: "dining-room-north" });
    const [unclustered] = plan([asset(2, "G5")], fixture.catalog, rows);
    expect("cluster" in unclustered!).toBe(false);
  });

  it("carries the cluster through the unknown-revision branch too, still omitting the key when absent", () => {
    const [clustered] = plan([{ ...asset(3), cluster: "dining-room-north" }], fixture.catalog, rows);
    expect(clustered).toMatchObject({ revision: "unknown", cluster: "dining-room-north" });
    const [unclustered] = plan([asset(3)], fixture.catalog, rows);
    expect("cluster" in unclustered!).toBe(false);
  });
});

describe("REQ-DRILL-014 clusterRollup totals plan lines per cluster, first-appearance order, unclustered last", () => {
  const line = (asset_id: string, cluster: string | undefined, est_labor_min: number): PlanLine => ({
    asset_id,
    revision: "G4",
    method: "intact",
    est_labor_min,
    basis: { kind: "declared" },
    ...(cluster === undefined ? {} : { cluster }),
  });

  it("returns one entry per cluster with summed counts and minutes", () => {
    const entries = clusterRollup([
      line("a1", "dining-room-north", 70),
      line("a2", "lobby", 40),
      line("a3", "dining-room-north", 30),
      line("a4", undefined, 20),
    ]);
    expect(entries).toEqual([
      { cluster: "dining-room-north", assets: 2, est_labor_min: 100 },
      { cluster: "lobby", assets: 1, est_labor_min: 40 },
      { cluster: null, assets: 1, est_labor_min: 20 },
    ]);
  });

  it("keeps the unclustered group last even when an unclustered line appears first, and interleaves named clusters", () => {
    const entries = clusterRollup([
      line("a1", undefined, 20),
      line("a2", "lobby", 40),
      line("a3", "dining-room-north", 70),
      line("a4", undefined, 10),
    ]);
    expect(entries.map((e) => e.cluster)).toEqual(["lobby", "dining-room-north", null]);
    expect(entries[2]).toEqual({ cluster: null, assets: 2, est_labor_min: 30 });
  });

  it("returns [] for no lines", () => {
    expect(clusterRollup([])).toEqual([]);
  });
});

describe("REQ-DRILL-004 leakage is reported beside every rate", () => {
  it("counts born − recovered − known in service per revision, non-zero for both", () => {
    expect(row("G4").leakage).toMatchObject({ born: 18, recovered: 14, in_service: 1, pending: 0, leaked: 3 });
    expect(row("G5").leakage).toMatchObject({ born: 16, recovered: 12, in_service: 2, pending: 1, leaked: 1 });
    expect(row("G4").leakage.rate!).toBeGreaterThan(row("G5").leakage.rate!);
  });

  it("carries the revision's leakage on every figure of every row, banded rows included", () => {
    expect(rows.length).toBeGreaterThan(6);
    for (const r of rows) {
      const all = figures(r);
      expect(all.length).toBeGreaterThan(0);
      for (const f of all) expect(f.leakage).toEqual(r.leakage);
    }
  });

  it("carries leakage on every feature row", () => {
    for (const f of featurePerformance(events, fixture.catalog, held)) {
      for (const fig of figures(f)) expect(fig.leakage.born).toBeGreaterThan(0);
      expect(f.leakage.leaked).toBeGreaterThan(0);
    }
  });
});

describe("REQ-DRILL-006 an asset whose only removal is held counts as pending, not recovered or leaked", () => {
  /** The figures of a row with the leakage taken out, so only rates, counts and sources remain. */
  const bare = (value: unknown): unknown => JSON.parse(JSON.stringify(value, (k, v) => (k === "leakage" ? undefined : v)));
  const without = () => revisionPerformance(events, fixture.catalog);

  it("lists the held removal as pending for G5 and nowhere else", () => {
    expect(held.map((e) => e.event_id)).toEqual([fixture.held_event_id]);
    expect(row("G5").leakage.pending).toBe(1);
    expect(rows.filter((r) => r.revision === "G4").every((r) => r.leakage.pending === 0)).toBe(true);
    expect(featurePerformance(events, fixture.catalog, held).find((f) => f.joint_type === "screwed")!.leakage).toMatchObject({ pending: 1, leaked: 1 });
  });

  it("changes no rate, no count and no source: the held asset moves from leaked to pending only", () => {
    const base = without();
    expect(bare(rows)).toEqual(bare(base));
    rows.forEach((r, i) => {
      const was = base[i]!.leakage;
      expect({ ...r.leakage, pending: 0, leaked: r.leakage.leaked + r.leakage.pending, rate: 0 }).toEqual({ ...was, pending: 0, rate: 0 });
      expect(was.pending).toBe(0);
    });
    expect(row("G5").leakage.leaked + row("G5").leakage.pending).toBe(without().find((r) => r.revision === "G5")!.leakage.leaked);
  });

  it("leaves a held removal out of every feature figure and source", () => {
    const base = featurePerformance(events, fixture.catalog);
    const withHeld = featurePerformance(events, fixture.catalog, held);
    expect(bare(withHeld)).toEqual(bare(base));
    for (const f of withHeld) for (const fig of figures(f)) expect(fig.sources).not.toContain(fixture.held_event_id);
  });

  it("counts an asset with a held removal and an observed event as in service, not pending", async () => {
    const observed = events.find((e) => e.event_type === "observed" && e.asset_ids[0] !== undefined)!;
    const heldAsset = held[0]!.asset_ids[0]!;
    const g5 = revisionPerformance([...events, { ...observed, event_id: "evt_extra", asset_ids: [heldAsset] }], fixture.catalog, { pending: held }).find((r) => r.revision === "G5" && r.band === "pooled")!;
    expect(g5.leakage).toMatchObject({ in_service: 3, pending: 0, leaked: 1 });
  });
});

describe("REQ-DRILL-005 every figure traces to signed events and carries its basis", () => {
  const all = (): Figure[] => [...rows.flatMap(figures), ...featurePerformance(events, fixture.catalog).flatMap(figures)];

  it("names only final events whose signatures meet the signer table", async () => {
    const final = new Set(events.map((e) => e.event_id));
    const sources = new Set(all().flatMap((f) => [...f.sources, ...f.leakage.sources]));
    expect(sources.size).toBeGreaterThan(100);
    for (const id of sources) {
      expect(final.has(id)).toBe(true);
      const read = await ledger.read(fixture.tenant, id);
      expect(read.held).toBe(false);
      expect(read.signatures.length).toBeGreaterThanOrEqual(requiredSigners(read.event_type as EventType).min);
    }
  });

  it("carries a measured n equal to the events behind it, or the declared basis", () => {
    for (const f of all()) {
      if (f.basis.kind === "measured") expect(f.basis.n).toBeGreaterThan(0);
      expect(["measured", "declared"]).toContain(f.basis.kind);
    }
    const removal = row("G4").removal.intact!.p50;
    expect(removal.basis).toEqual({ kind: "measured", n: 12 });
    expect(removal.sources).toHaveLength(12);
  });

  it("reports a revision with no recovered asset on the declared basis", () => {
    const g6: CatalogRevision = { ...rev("G5"), version: 4, label: "G6", supersedes: rev("G5"), components: [], joints: [], recovery_method: [{ method: "intact", declared_labor_min: 25 }] };
    const next = revisionPerformance(events, [...fixture.catalog, g6]).find((r) => r.revision === "G6")!;
    expect(next.removal.intact!.p50).toMatchObject({ value: 25, basis: { kind: "declared" } });
  });

  it("leaves a held event out of every figure", () => {
    expect(events.some((e) => e.event_id === fixture.held_event_id)).toBe(false);
    expect(fixture.events.some((e) => e.event_id === fixture.held_event_id)).toBe(true);
    const sources = new Set(all().flatMap((f) => f.sources));
    expect(sources.has(fixture.held_event_id)).toBe(false);
    expect(row("G5").removal.intact!.p50.basis).toEqual({ kind: "measured", n: 12 });
  });
});

describe("REQ-PASSPORT-009 the drill keys a catalog revision by manufacturer, model reference and version", () => {
  const OTHER = "pty_01JC8K2M4N6P8R0T2V4X6Z8P99";

  it("keeps two manufacturers' BTH-2S revisions with the same label apart", () => {
    const { supersedes: _, ...g4 } = rev("G4");
    const rival: CatalogRevision = { ...g4, manufacturer: OTHER };
    const both = revisionPerformance(events, [...fixture.catalog, rival]);
    const same = both.filter((r) => r.revision === "G4" && r.band === "pooled");
    expect(same.map((r) => r.manufacturer).sort()).toEqual([rev("G4").manufacturer, OTHER].sort());
    expect(same.find((r) => r.manufacturer === OTHER)!.leakage.born).toBe(0);
    expect(same.find((r) => r.manufacturer === rev("G4").manufacturer)!.leakage.born).toBe(18);
  });

  it("follows the typed supersedes ref and not the label: a relabelled successor is still found", () => {
    const relabelled = fixture.catalog.map((c) => (c.version === 3 ? { ...c, label: "second generation" } : c));
    expect(compareWithSuccessor(rows, relabelled, rev("G4")).successor).toBe("second generation");
    const elsewhere = fixture.catalog.map((c) => (c.version === 3 ? { ...c, supersedes: { ...rev("G4"), manufacturer: OTHER } } : c));
    expect(() => compareWithSuccessor(rows, elsewhere, rev("G4"))).toThrow(/no revision/);
  });

  it("plans by manufacturer, model reference and version", () => {
    const [line] = plan([{ asset_id: "ast_1", manufacturer: rev("G5").manufacturer, model_reference: "BTH-2S", version: 3 }], fixture.catalog, rows);
    expect(line).toMatchObject({ revision: "G5", est_labor_min: row("G5").removal.intact!.p50.value });
    expect(() => plan([{ asset_id: "ast_1", manufacturer: OTHER, model_reference: "BTH-2S", version: 3 }], fixture.catalog, rows)).toThrow(/no intact estimate/);
  });
});

describe("REQ-DRILL-010 the drill fixtures use per-fraction dispositions", () => {
  const finals = (label: string) => {
    const ids = new Set(fixture.assets.filter((a) => a.revision === label).map((a) => a.asset_id));
    return events.filter((e) => e.event_type === "disposition_final" && ids.has(e.asset_ids[0]!));
  };
  type Line = { material: string; mass_kg: number; route: string; classification: { scheme: string; code: string }[]; facility_party_id: string; end_of_waste: boolean };
  const lines = (e: EventRow) => e.payload["lines"] as Line[];
  const codes = (l: Line) => l.classification.map((c) => `${c.scheme}:${c.code}`);

  it("gives every disposition one line per fraction with a route, a facility and a mass", () => {
    for (const e of [...finals("G4"), ...finals("G5")]) {
      expect(lines(e).length).toBeGreaterThanOrEqual(3);
      for (const l of lines(e)) expect(l).toMatchObject({ material: expect.stringContaining("/vocab/material/"), route: expect.stringMatching(/^[a-z]+$/), facility_party_id: expect.stringMatching(/^pty_/) });
    }
  });

  it("carries the EU codes as eu-wfd-2008-98 classifications beside the route", () => {
    for (const e of [...finals("G4"), ...finals("G5")]) {
      for (const l of lines(e)) {
        expect(l.classification).toHaveLength(1);
        expect(l.classification[0]).toMatchObject({ scheme: "eu-wfd-2008-98", code: expect.stringMatching(/^R\d+$/) });
      }
    }
  });

  it("sends G4's never-separated bonded vinyl to recovery, not recycling", () => {
    expect(finals("G4")).toHaveLength(14);
    for (const e of finals("G4")) {
      const vinyl = lines(e).find((l) => l.material.endsWith("/vinyl"))!;
      expect(vinyl).toMatchObject({ route: "recovery", end_of_waste: false });
      expect(codes(vinyl)).toEqual(["eu-wfd-2008-98:R1"]);
      expect(lines(e).filter((l) => l.route !== "recovery").map((l) => l.material.split("/").pop())).toEqual(["steel", "plywood"]);
    }
  });

  it("keeps G5's separated fractions in reuse", () => {
    expect(finals("G5")).toHaveLength(12);
    for (const e of finals("G5")) {
      expect(lines(e).map((l) => l.route)).toEqual(["redeploy", "redeploy", "redeploy"]);
      expect(lines(e).map(codes)).toEqual([["eu-wfd-2008-98:R12"], ["eu-wfd-2008-98:R12"], ["eu-wfd-2008-98:R12"]]);
    }
  });
});

/** The pooled G4 diversion with every `disposition_final` line sent to `route`, or with no line at all when `route` is undefined. */
const diversionWith = (route: string | undefined) => {
  const changed = events.map((e) =>
    e.event_type !== "disposition_final"
      ? e
      : { ...e, payload: { ...e.payload, lines: route === undefined ? [] : (e.payload["lines"] as object[]).map((l) => ({ ...l, route })) } },
  );
  return revisionPerformance(changed, fixture.catalog).find((r) => r.revision === "G4" && r.band === "pooled")!.diversion_pct;
};

describe("REQ-DRILL-011 diversion is the weighed mass on a reuse or recycling route over the weighed total", () => {
  it("reports 0% when every fraction goes to disposal, and counts the mass as disposed", () => {
    const d = diversionWith("disposal");
    expect(d.value).toBe(0);
    expect(d.diverted_kg).toBe(0);
    expect(d.disposed_kg).toBeGreaterThan(0);
  });

  it("reports 0% for energy recovery alone and shows it as its own line", () => {
    const d = diversionWith("recovery");
    expect(d.value).toBe(0);
    expect(d.energy_recovery_kg).toBeGreaterThan(0);
    expect(d.disposed_kg).toBe(0);
  });

  it("counts an asset with no line as not diverted", () => {
    expect(diversionWith(undefined).value).toBe(0);
  });

  it("reports the recycled mass over the weighed total, with G4's vinyl as energy recovery beside it", () => {
    const d = row("G4").diversion_pct;
    expect(d.value).toBeCloseTo((d.diverted_kg / d.weighed_kg) * 100, 1);
    expect(d.diverted_kg).toBeGreaterThan(0);
    expect(d.energy_recovery_kg).toBeGreaterThan(0);
    expect(d.diverted_kg + d.energy_recovery_kg + d.disposed_kg).toBeLessThan(d.weighed_kg);
    expect(row("G5").diversion_pct.energy_recovery_kg).toBe(0);
    expect(row("G5").diversion_pct.value!).toBeGreaterThan(d.value!);
  });
});

describe("REQ-DRILL-012 fractions plus residual_kg equal the weighed input within the tolerance", () => {
  const sum = (xs: number[]) => xs.reduce((s, x) => s + x, 0);

  it("balances every fixture asset: |weighed − Σ fractions − residual_kg| ≤ MASS_BALANCE_TOLERANCE × weighed", () => {
    expect(MASS_BALANCE_TOLERANCE).toBe(0.02);
    const processed = events.filter((e) => e.event_type === "processed");
    expect(processed.length).toBeGreaterThan(0);
    for (const p of processed) {
      const weighed = events.find((e) => e.event_type === "weighed" && e.asset_ids[0] === p.asset_ids[0])!;
      const input = Number(weighed.payload["mass_kg"]);
      const fractions = sum((p.payload["fractions"] as { mass_kg: number }[]).map((f) => f.mass_kg));
      expect(Math.abs(input - fractions - Number(p.payload["residual_kg"]))).toBeLessThanOrEqual(MASS_BALANCE_TOLERANCE * input);
    }
  });

  it("reports the residual and no unbalanced asset, and counts an asset whose residual is missing", () => {
    for (const label of ["G4", "G5"]) {
      const d = row(label).diversion_pct;
      expect(d.residual_kg).toBeGreaterThan(0);
      expect(d.unbalanced).toBe(0);
    }
    const stripped = events.map((e) => (e.event_type === "processed" ? { ...e, payload: { ...e.payload, residual_kg: undefined } } : e));
    const g5 = revisionPerformance(stripped, fixture.catalog).find((r) => r.revision === "G5" && r.band === "pooled")!;
    // The youngest G5 asset lost only 2% to wear, which is within the tolerance without a recorded residual.
    expect(g5.diversion_pct.unbalanced).toBe(11);
  });
});
