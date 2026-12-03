import { describe, expect, it } from "vitest";
import { MemoryEventStore, MemoryKeyRegistry, MemoryPassportStore } from "../src/index";
import type { EventRow, KeyRecord, Passport, SignatureRow } from "@loopledger/ports";

const passport = (assetId: string, tenantId = "pilot-northside"): Passport => ({
  "@context": ["https://loopledger.org/schema/v0.1/context.jsonld"],
  "@type": "Passport",
  asset_id: assetId,
  passport_id: "LL-NORTHSIDE-000001",
  tenant_id: tenantId,
  kind: "unit",
  revision: { basis: "unknown" },
  owner: { party_id: "pty_01JDPC0000000000000000SND1", record_access: "full" },
  origin: { site_id: "site-northside-01", source_event: "evt_01JDPC0000000000000000B0RN" },
});

const key = (keyId: string): KeyRecord => ({
  key_id: keyId,
  party_id: "pty_01JDPC0000000000000000SND1",
  alg: "EdDSA",
  mode: "test",
  public_key: "MCowBQYDK2VwAyEAGb9FAWthY8l70jSJQNJ0b2R4qMYgHP0n9k6CJL9PTmU=",
  valid_from: "2026-11-13T00:00:00.000Z",
});

const event = (n: number): EventRow => ({
  event_id: `evt_01JDPC0000000000000000EV${String(n).padStart(2, "0")}`,
  tenant_id: "pilot-northside",
  event_type: "weighed",
  asset_ids: ["ast_01JDPC0000000000000000A0001"],
  occurred_at: "2026-11-13T08:00:00Z",
  recorded_at: "2026-11-13T08:00:05Z",
  payload: { note: "opaque until #6 lands" },
});

/** A plain signature row the store-level case appends (its JWS is not verified at the store level). */
const sig = (n: number): SignatureRow => ({
  sig_id: `sig_01JDPC0000000000000000SG${String(n).padStart(2, "0")}`,
  party_id: "pty_01JDPC0000000000000000SND1",
  key_id: "did:key:z6MkTest",
  alg: "EdDSA",
  signed_hash: "sha256:" + "0".repeat(64),
  signed_at: "2026-11-13T08:01:00Z",
  role_at_signing: "scale",
  signature: "eyJhbGciOiJFZERTQSJ9..c2ln",
});

describe("REQ-LEDGER-001 the memory EventStore port", () => {
  it("returns every signature across several events in the order it was appended (allSignatures)", async () => {
    const store = new MemoryEventStore("pilot");
    expect(store.mode).toBe("pilot");
    const [first, second, third] = [event(1), event(2), event(3)];
    await store.append(first);
    await store.append(second);
    await store.append(third);
    expect(await store.allSignatures()).toEqual([]);
    await store.appendSignature(first.event_id, sig(1));
    await store.appendSignature(first.event_id, sig(2));
    await store.appendSignature(second.event_id, sig(3));
    await store.appendSignature(third.event_id, sig(4));
    expect((await store.allSignatures()).map((s) => s.sig_id)).toEqual([sig(1).sig_id, sig(2).sig_id, sig(3).sig_id, sig(4).sig_id]);
    // A copy is returned, never the stored row.
    const all = await store.allSignatures();
    all[0]!.party_id = "tampered";
    expect((await store.allSignatures())[0]!.party_id).toBe(sig(1).party_id);
  });
});

describe("REQ-PORTS-001 the PassportStore port", () => {
  it("stores a passport, returns copies, and refuses a second passport for an asset", async () => {
    const store = new MemoryPassportStore("pilot");
    expect(store.mode).toBe("pilot");
    await store.put(passport("ast_01JDPC0000000000000000A0001"));
    const got = await store.get("ast_01JDPC0000000000000000A0001");
    expect(got?.passport_id).toBe("LL-NORTHSIDE-000001");
    if (got) got.tenant_id = "tampered";
    expect((await store.get("ast_01JDPC0000000000000000A0001"))?.tenant_id).toBe("pilot-northside");
    await expect(store.put(passport("ast_01JDPC0000000000000000A0001"))).rejects.toThrow("already has a passport");
    expect(await store.get("ast_01JDPC0000000000000000A0002")).toBeUndefined();
  });

  it("lists a tenant's passports in the order they were stored, and only theirs", async () => {
    const store = new MemoryPassportStore("pilot");
    await store.put(passport("ast_01JDPC0000000000000000A0001", "tenant-1"));
    await store.put(passport("ast_01JDPC0000000000000000A0002", "tenant-2"));
    await store.put(passport("ast_01JDPC0000000000000000A0003", "tenant-1"));
    expect((await store.list("tenant-1")).map((p) => p.asset_id)).toEqual(["ast_01JDPC0000000000000000A0001", "ast_01JDPC0000000000000000A0003"]);
    expect(await store.list("tenant-3")).toEqual([]);
  });

  it("can be discarded only when pilot (REQ-LEDGER-010)", async () => {
    const pilot = new MemoryPassportStore("pilot");
    await pilot.put(passport("ast_01JDPC0000000000000000A0001"));
    pilot.discard();
    expect(await pilot.get("ast_01JDPC0000000000000000A0001")).toBeUndefined();
    const evidence = new MemoryPassportStore("evidence");
    expect(() => evidence.discard()).toThrow("only a pilot store can be discarded");
  });
});

describe("REQ-PORTS-002 the KeyRegistry port", () => {
  it("registers a key, resolves a copy, and refuses a repeat key_id", async () => {
    const registry = new MemoryKeyRegistry();
    await registry.register(key("did:key:z6MkTest"));
    const got = await registry.resolve("did:key:z6MkTest");
    expect(got?.alg).toBe("EdDSA");
    if (got) got.party_id = "tampered";
    expect((await registry.resolve("did:key:z6MkTest"))?.party_id).toBe("pty_01JDPC0000000000000000SND1");
    await expect(registry.register(key("did:key:z6MkTest"))).rejects.toThrow("already registered");
    expect(await registry.resolve("did:key:z6MkNope")).toBeUndefined();
  });

  it("registers keys per party without interfering with each other", async () => {
    const registry = new MemoryKeyRegistry();
    await registry.register(key("did:key:z6MkSender"));
    await registry.register({ ...key("did:key:z6MkReceiver"), party_id: "pty_01JDPC0000000000000000RCV1" });
    expect((await registry.resolve("did:key:z6MkReceiver"))?.party_id).toBe("pty_01JDPC0000000000000000RCV1");
  });
});
