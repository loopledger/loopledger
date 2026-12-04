// REQ-LEDGER-014 — the route_fallback service signer (`packages/ledger/src/service-signer.ts`).
// Every key here is generated in-test (`generateKeyPairSync("ed25519")`, PKCS#8 PEM export): no
// test reads `SYSTEM_SIGNING_KEY` or any real key material. The encoder copy inside the signer is
// pinned to the RFC 8032 TEST 1 known vector, the same one `apps/server/test/didkey.test.ts` uses,
// so the two encoders cannot drift silently.
import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { MemoryEventStore, MemoryEvidenceStore, MemoryKeyResolver } from "@loopledger/adapter-memory";
import type { EventRow, LedgerMode, SignatureRow } from "@loopledger/ports";
import { Ledger, serviceSigner, signGatePassed, signRouteFallback, verifyGatePassed, verifyRouteFallback, SigningKeyMissing } from "../src/index";

const TENANT = "acme-hospitality";
const ULID = "0123456789ABCDEFGHJKMNPQRS";
const evt = (n: number) => `evt_${ULID.slice(0, 24)}${String(n).padStart(2, "0")}`;
const ASSET = `ast_${ULID}`;
const SYSTEM_PARTY = `pty_${ULID.slice(0, 24)}99`;

/** An Ed25519 keypair as the PKCS#8 PEM the service signer takes, plus its SPKI DER base64. */
const generatedKey = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    pem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    public_key: publicKey.export({ format: "der", type: "spki" }).toString("base64"),
  };
};

const service = generatedKey();
const other = generatedKey();

/** A `route_fallback` event with the payload fields the fallback carries. */
const fallback = (n = 1, extra: Partial<EventRow> = {}): EventRow => ({
  event_id: evt(n),
  tenant_id: TENANT,
  event_type: "route_fallback",
  asset_ids: [ASSET],
  occurred_at: "2026-02-02T08:00:00Z",
  recorded_at: "2026-02-02T08:00:05Z",
  payload: {
    from_step: "processing",
    to_step: "recycling",
    trigger: "cutoff",
  },
  ...extra,
});

const signedAt = "2026-02-02T08:00:10Z";
let sigCount = 0;
const sign = (event: EventRow): SignatureRow =>
  signRouteFallback(event, serviceSigner(service.pem), {
    sig_id: `sig_${++sigCount}`,
    party_id: SYSTEM_PARTY,
    signed_at: signedAt,
  });

/** The ledger with the derived service key registered for the system party. */
const setup = (mode: LedgerMode = "evidence") => {
  const resolver = new MemoryKeyResolver();
  resolver.register({
    key_id: serviceSigner(service.pem).keyId,
    party_id: SYSTEM_PARTY,
    alg: "EdDSA",
    mode: mode === "pilot" ? "test" : "production",
    public_key: service.public_key,
    valid_from: "2026-01-01T00:00:00Z",
    valid_until: "2027-01-01T00:00:00Z",
  });
  return new Ledger(new MemoryEventStore(mode), new MemoryEvidenceStore(mode), resolver, mode);
};

/** The RFC 8032 TEST 1 private key as PKCS#8 PEM: the fixed key whose public half the vector pins. */
const rfc8032Test1Pem = (): string => {
  const hex =
    "302e020100300506032b657004220420" +
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
  return createPrivateKey({ key: Buffer.from(hex, "hex"), format: "der", type: "pkcs8" })
    .export({ format: "pem", type: "pkcs8" })
    .toString();
};

describe("REQ-LEDGER-014 route_fallback service signer", () => {
  it("round-trips: signs with the PEM, verifies against the derived public key, and the ledger accepts the row unheld", async () => {
    const ledger = setup();
    const event = fallback();
    const signer = serviceSigner(service.pem);
    const signature = sign(event);

    expect(verifyRouteFallback(event, signature, signer.publicKey)).toBe(true);

    expect(await ledger.append({ ...event, signatures: [signature] })).toEqual({ event_id: event.event_id, held: false });
    const read = await ledger.read(TENANT, event.event_id);
    expect(read.held).toBe(false);
    expect(read.signatures).toHaveLength(1);
  });

  it("pins the did:key encoder to the RFC 8032 TEST 1 known vector", () => {
    expect(serviceSigner(rfc8032Test1Pem()).keyId).toBe("did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw"); // gitleaks:allow
  });

  it("returns false when to_step, trigger or occurred_at is tampered after signing, and the ledger refuses the append", async () => {
    const ledger = setup();
    const mutations = [
      (e: EventRow): EventRow => ({ ...e, payload: { ...(e.payload as Record<string, unknown>), to_step: "resale" } }),
      (e: EventRow): EventRow => ({ ...e, payload: { ...(e.payload as Record<string, unknown>), trigger: "receiver_withdrew" } }),
      (e: EventRow): EventRow => ({ ...e, occurred_at: "2026-02-02T09:00:00Z" }),
    ];
    for (const mutate of mutations) {
      const event = fallback();
      const signature = sign(event);
      const tampered = mutate(event);
      expect(verifyRouteFallback(tampered, signature, service.public_key)).toBe(false);

      // The ledger refuses; the message may name the hash or the verification, so assert the refusal only.
      await expect(ledger.append({ ...tampered, signatures: [signature] })).rejects.toThrow();
    }
  });

  it("returns false against another generated public key", () => {
    const event = fallback();
    const signature = sign(event);
    expect(verifyRouteFallback(event, signature, other.public_key)).toBe(false);
    expect(verifyRouteFallback(event, signature, service.public_key)).toBe(true);
  });

  it("throws SigningKeyMissing for undefined, empty and whitespace PEM, and produces no signature", () => {
    for (const pem of [undefined, "", "  "]) {
      expect(() => serviceSigner(pem)).toThrow(SigningKeyMissing);
    }
  });

  it("refuses an RSA or EC PEM with a message that never contains the key text", () => {
    const nonEd25519 = [
      generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey,
      generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
    ];
    for (const privateKey of nonEd25519) {
      const pem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
      let message = "";
      try {
        serviceSigner(pem);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toContain("Ed25519");
      // The body lines of the PEM are the key text; none of them may appear in the refusal.
      for (const line of pem.split("\n").filter((l) => l !== "" && !l.startsWith("-----"))) {
        expect(message).not.toContain(line);
      }
    }
  });

  it("refuses to sign a non-route_fallback event", () => {
    const event = fallback(2, { event_type: "route_confirmed" });
    expect(() => sign(event)).toThrow(/route_fallback/);
  });
});


// --- REQ-LEDGER-015: the gate_passed service signer (issue #386) ---

/** A `gate_passed` event with the payload the T-14 freeze carries (event.schema.json payload_gate_passed). */
const gate = (n = 1, extra: Partial<EventRow> = {}): EventRow => ({
  event_id: evt(n),
  tenant_id: TENANT,
  event_type: "gate_passed",
  asset_ids: [ASSET],
  occurred_at: "2026-02-02T08:00:00Z",
  recorded_at: "2026-02-02T08:00:05Z",
  payload: {
    gate: "T-14",
    inputs_snapshot: { window: { start: "2026-02-16T08:00:00Z", end: "2026-02-18T18:00:00Z" }, lines: [] },
  },
  ...extra,
});

let gateSigCount = 0;
const signGate = (event: EventRow): SignatureRow =>
  signGatePassed(event, serviceSigner(service.pem), {
    sig_id: `sig_gate_${String(++gateSigCount).padStart(2, "0")}`,
    party_id: SYSTEM_PARTY,
    signed_at: signedAt,
  });

describe("REQ-LEDGER-015 gate_passed service signer", () => {
  it("round-trips: signs with the PEM, verifies against the derived public key, and the ledger accepts the row unheld", async () => {
    const ledger = setup();
    const event = gate();
    const signer = serviceSigner(service.pem);
    const signature = signGate(event);

    expect(verifyGatePassed(event, signature, signer.publicKey)).toBe(true);

    // `gate_passed` requires one of `system`/`inspector` (REQUIRED_SIGNERS); the system role completes it.
    expect(await ledger.append({ ...event, signatures: [signature] })).toEqual({ event_id: event.event_id, held: false });
    const read = await ledger.read(TENANT, event.event_id);
    expect(read.held).toBe(false);
    expect(read.signatures).toHaveLength(1);
  });

  it("returns false when the inputs_snapshot or any signed field is tampered after signing, and the ledger refuses the append", async () => {
    const ledger = setup();
    const mutations = [
      (e: EventRow): EventRow => ({
        ...e,
        payload: { ...(e.payload as Record<string, unknown>), inputs_snapshot: { window: { start: "2026-03-01T08:00:00Z" }, lines: ["moved"] } },
      }),
      (e: EventRow): EventRow => ({ ...e, payload: { ...(e.payload as Record<string, unknown>), gate: "T-7" } }),
      (e: EventRow): EventRow => ({ ...e, occurred_at: "2026-02-02T09:00:00Z" }),
    ];
    for (const mutate of mutations) {
      const event = gate();
      const signature = signGate(event);
      const tampered = mutate(event);
      expect(verifyGatePassed(tampered, signature, service.public_key)).toBe(false);
      await expect(ledger.append({ ...tampered, signatures: [signature] })).rejects.toThrow();
    }
  });

  it("returns false against another generated public key", () => {
    const event = gate();
    const signature = signGate(event);
    expect(verifyGatePassed(event, signature, other.public_key)).toBe(false);
    expect(verifyGatePassed(event, signature, service.public_key)).toBe(true);
  });

  it("binds the system role and the EdDSA alg, and never throws on malformed rows", () => {
    const event = gate();
    const signature = signGate(event);
    expect(signature.role_at_signing).toBe("system");
    expect(signature.alg).toBe("EdDSA");

    // The verifier checks both fields itself: a row carrying either other value fails as a plain false.
    expect(verifyGatePassed(event, { ...signature, role_at_signing: "inspector" }, service.public_key)).toBe(false);
    expect(verifyGatePassed(event, { ...signature, alg: "ES256" }, service.public_key)).toBe(false);
    expect(verifyGatePassed(event, { ...signature, signed_hash: "sha256:00" }, service.public_key)).toBe(false);
    // A JWS that is not parseable, a public key that is not SPKI DER base64 — false, never a throw.
    expect(verifyGatePassed(event, { ...signature, signature: "not-a-jws" }, service.public_key)).toBe(false);
    expect(verifyGatePassed(event, signature, "not key material")).toBe(false);
  });

  it("refuses to sign a non-gate_passed event", () => {
    const event = gate(2, { event_type: "route_fallback" });
    expect(() => signGate(event)).toThrow(/gate_passed/);
  });
});
