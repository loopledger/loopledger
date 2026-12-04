import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { describe, expect, it } from "vitest";
import { MemoryEventStore, MemoryEvidenceStore, MemoryKeyResolver } from "@loopledger/adapter-memory";
import type { EventRow, LedgerMode, SignatureRow } from "@loopledger/ports";
import { Ledger, checkpointOf, merkleRoot, sha256, signEvent, verifyCheckpoint } from "../src/index";

// The fixture builders are copied from `ledger.test.ts`, whose module-local constants are not exported and which this
// file must not edit (issue #347 Touches). Keys come from fixed seeds: nothing secret is committed.
const TENANT = "acme-hospitality";
const ULID = "0123456789ABCDEFGHJKMNPQRS";
const evt = (n: number) => `evt_${ULID.slice(0, 24)}${String(n).padStart(2, "0")}`;
const ASSET = `ast_${ULID}`;
const party = (n: number) => `pty_${ULID.slice(0, 24)}${String(n).padStart(2, "0")}`;
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");

const keyFor = (name: string) => {
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, createHash("sha256").update(`seed:${name}`).digest()]), format: "der", type: "pkcs8" });
  const public_key = createPublicKey(privateKey).export({ format: "der", type: "spki" }).toString("base64");
  return { privateKey, public_key };
};

const keys = { sender: keyFor("sender"), receiver: keyFor("receiver"), scale: keyFor("scale"), other: keyFor("other") };
const owners: Record<keyof typeof keys, number> = { sender: 1, receiver: 2, scale: 3, other: 4 };

const setup = (mode: LedgerMode = "evidence", keyMode: "test" | "production" = mode === "pilot" ? "test" : "production") => {
  const resolver = new MemoryKeyResolver();
  for (const [name, k] of Object.entries(keys)) {
    resolver.register({ key_id: `key-${name}`, party_id: party(owners[name as keyof typeof keys]), alg: "EdDSA", mode: keyMode, public_key: k.public_key, valid_from: "2026-01-01T00:00:00Z", valid_until: "2027-01-01T00:00:00Z" });
  }
  const events = new MemoryEventStore(mode);
  const evidence = new MemoryEvidenceStore(mode);
  return { events, evidence, resolver, ledger: new Ledger(events, evidence, resolver, mode) };
};

const base = (n: number, type: string, extra: Partial<EventRow> = {}): EventRow => ({
  event_id: evt(n),
  tenant_id: TENANT,
  event_type: type,
  asset_ids: [ASSET],
  occurred_at: "2026-02-02T08:00:00Z",
  recorded_at: "2026-02-02T08:00:05Z",
  payload: { note: "opaque until #6 lands" },
  ...extra,
});

let sigCount = 0;
const sig = (event: EventRow, name: keyof typeof keys, role: string, over: Partial<SignatureRow> = {}): SignatureRow => ({
  ...signEvent(event, keys[name].privateKey, {
    sig_id: `sig_${++sigCount}`,
    key_id: `key-${name}`,
    party_id: party(owners[name]),
    role_at_signing: role,
    signed_at: "2026-02-02T08:00:10Z",
    ...over,
  }),
  ...over,
});

const weighed = (n = 2): EventRow => base(n, "weighed");

/** A real signed log of three events, appended through the ledger and read back whole. */
const signedLog = async () => {
  const { ledger } = setup();
  for (const event of [weighed(2), weighed(3), weighed(4)]) await ledger.append({ ...event, signatures: [sig(event, "scale", "scale")] });
  return ledger.log();
};

describe("REQ-LEDGER-013 the checkpoint of a log is its count, last event and Merkle root", () => {
  it("verifies its own checkpoint", async () => {
    const log = await signedLog();
    expect(verifyCheckpoint(log, checkpointOf(log))).toEqual({ ok: true });
  });

  it("still verifies after two more events are appended", async () => {
    const { ledger } = setup();
    for (const event of [weighed(2), weighed(3)]) await ledger.append({ ...event, signatures: [sig(event, "scale", "scale")] });
    const checkpoint = checkpointOf(await ledger.log());
    for (const event of [weighed(4), weighed(5)]) await ledger.append({ ...event, signatures: [sig(event, "scale", "scale")] });
    expect(verifyCheckpoint(await ledger.log(), checkpoint)).toEqual({ ok: true });
  });

  it("fails with a reason when a checkpointed event is edited", async () => {
    const log = await signedLog();
    const edited = structuredClone(log);
    edited[1]!.payload = { note: "edited" };
    expect(verifyCheckpoint(edited, checkpointOf(log))).toEqual({ ok: false, reason: "the checkpointed prefix has a different Merkle root" });
  });

  it("fails when two checkpointed events are swapped", async () => {
    const log = await signedLog();
    const swapped = structuredClone(log);
    const [first, second] = [swapped[0]!, swapped[1]!];
    swapped[0] = second;
    swapped[1] = first;
    expect(verifyCheckpoint(swapped, checkpointOf(log))).toEqual({ ok: false, reason: "the checkpointed prefix has a different Merkle root" });
  });

  it("fails when the log is cut short of the checkpointed prefix", async () => {
    const log = await signedLog();
    expect(verifyCheckpoint(log.slice(0, 2), checkpointOf(log))).toEqual({ ok: false, reason: "the log is shorter than the checkpointed event_count" });
  });

  it("checks the empty log's checkpoint exactly, and verifies it", () => {
    expect(checkpointOf([])).toEqual({ event_count: 0, last_event_id: null, merkle_root: sha256("") });
    // `sha256("")` is the `sha256:`-prefixed string; against node:crypto hex that prefix is added (REQ-LEDGER-005 precedent).
    expect(checkpointOf([]).merkle_root).toBe(`sha256:${createHash("sha256").update("").digest("hex")}`);
    expect(verifyCheckpoint([], checkpointOf([]))).toEqual({ ok: true });
  });

  it("roots the checkpoint in the same Merkle root as the log", async () => {
    const log = await signedLog();
    expect(checkpointOf(log).merkle_root).toBe(merkleRoot(log));
  });

  it("refuses a malformed checkpoint with a reason instead of normalizing it", async () => {
    const log = await signedLog();
    const malformed: unknown[] = [
      { ...checkpointOf(log), event_count: -1 },
      { ...checkpointOf(log), event_count: 1.5 },
      { ...checkpointOf(log), event_count: "3" },
      { last_event_id: checkpointOf(log).last_event_id, merkle_root: checkpointOf(log).merkle_root },
      { ...checkpointOf(log), merkle_root: 0 },
    ];
    for (const checkpoint of malformed) {
      const result = verifyCheckpoint(log, checkpoint as Parameters<typeof verifyCheckpoint>[1]);
      expect(result.ok).toBe(false);
      if (result.ok) throw new Error("a malformed checkpoint verified");
      expect(result.reason).toEqual(expect.any(String));
    }
    expect(verifyCheckpoint(log, { ...checkpointOf(log), event_count: -1 })).toEqual({ ok: false, reason: "the checkpoint's event_count is not a non-negative integer" });
  });
});
