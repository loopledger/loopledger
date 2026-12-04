// The service signer for `route_fallback` events (issue #357): the automatic fallback at cutoff is
// written by the service itself, so it is signed with the service's own Ed25519 key under the
// `system` role (`REQUIRED_SIGNERS`, packages/spec). The caller passes the PKCS#8 PEM — this
// package never reads `process.env` — and gets a signer whose `key_id` is the derived key's
// `did:key`, the same encoding the server recomputes for registered keys.
//
// The `did:key` encoder below is a copy of `apps/server/src/didkey.ts` (`didKeyFromSpki`): a
// package cannot import from an app, and the done-when limits this change to the files it names.
// Divergence is pinned by the RFC 8032 known-vector test in `service-signer.test.ts`, which asserts
// the same `did:key` the server's own test does.
import { createPrivateKey, createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { EventRow, SignatureRow } from "@loopledger/ports";
import { VERIFIERS, detachedSignature, eventHash, jwsSigningInput, signEvent } from "./crypto";

/** Thrown by `serviceSigner` when no key material is given: undefined, empty or whitespace-only PEM. */
export class SigningKeyMissing extends Error {
  constructor() {
    super("a service signing key is required: pass the PKCS#8 PEM of an Ed25519 private key");
    this.name = "SigningKeyMissing";
  }
}

// --- did:key encoding (copied from apps/server/src/didkey.ts; see the header comment) ---

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_SPKI = /^MCowBQYDK2VwAyEA/; // the fixed 12 algorithm bytes of an Ed25519 SPKI DER, in base64

const base58btc = (bytes: Uint8Array): string => {
  let value = 0n;
  for (const byte of bytes) value = value * 256n + BigInt(byte);
  let text = "";
  while (value > 0n) {
    text = ALPHABET[Number(value % 58n)] + text;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    text = `1${text}`;
  }
  return text;
};

const fromBase64 = (text: string): Uint8Array | undefined => {
  try {
    return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  } catch {
    return undefined;
  }
};

/**
 * The `did:key:z6Mk…` of an Ed25519 public key given as SPKI DER base64 (the `KeyRecord.public_key`
 * form), or undefined when the bytes are not an Ed25519 SPKI. Multicodec prefix `0xed 0x01`, then
 * the 32 raw key bytes the SPKI carries.
 */
const didKeyFromSpki = (publicKey: string): string | undefined => {
  if (!ED25519_SPKI.test(publicKey)) return undefined;
  const der = fromBase64(publicKey);
  if (!der || der.length !== 44) return undefined;
  const raw = der.slice(12);
  const multicodec = new Uint8Array([0xed, 0x01, ...raw]);
  return `did:key:z${base58btc(multicodec)}`;
};

// --- the signer ---

export interface ServiceSigner {
  privateKey: KeyObject;
  /** SPKI DER base64 — the `KeyRecord.public_key` form the ledger's verifiers take. */
  publicKey: string;
  /** The public key's `did:key:z6Mk…`, the `key_id` the signature row and the key record carry. */
  keyId: string;
}

/**
 * Derives the service signer from a PKCS#8 PEM. Throws `SigningKeyMissing` when the PEM is missing,
 * empty or whitespace-only, and refuses a key that is not Ed25519 (RSA, EC, …) with an error that
 * names the problem and never contains the key text.
 */
export const serviceSigner = (pem: string | undefined): ServiceSigner => {
  if (typeof pem !== "string" || pem.trim() === "") throw new SigningKeyMissing();
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey(pem);
  } catch {
    // The parse error can echo key text; rethrow without it.
    throw new Error("the service signing key is not a readable PKCS#8 private key");
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`the service signing key is a ${String(privateKey.asymmetricKeyType)} key, not an Ed25519 key`);
  }
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).toString("base64");
  const keyId = didKeyFromSpki(publicKey);
  if (keyId === undefined) throw new Error("the service signing key's public part is not an Ed25519 SPKI");
  return { privateKey, publicKey, keyId };
};

/**
 * Signs a `route_fallback` event as the service, with the `system` role the event type requires.
 * Throws when the event is of any other type: the service key signs fallbacks only.
 */
export const signRouteFallback = (
  event: EventRow,
  signer: ServiceSigner,
  fields: Pick<SignatureRow, "sig_id" | "party_id" | "signed_at">,
): SignatureRow => {
  if (event.event_type !== "route_fallback") {
    throw new Error(`signRouteFallback signs route_fallback events only, not ${String(event.event_type)}`);
  }
  return signEvent(event, signer.privateKey, {
    ...fields,
    key_id: signer.keyId,
    role_at_signing: "system",
  });
};



/**
 * Signs a `gate_passed` event as the service, with the `system` role the event type accepts
 * (REQUIRED_SIGNERS: one of `system`/`inspector`) — the T-14 freeze (issue #386). Throws when the
 * event is of any other type: the service key signs the gate only, never an operator's events.
 */
export const signGatePassed = (
  event: EventRow,
  signer: ServiceSigner,
  fields: Pick<SignatureRow, "sig_id" | "party_id" | "signed_at">,
): SignatureRow => {
  if (event.event_type !== "gate_passed") {
    throw new Error(`signGatePassed signs gate_passed events only, not ${String(event.event_type)}`);
  }
  return signEvent(event, signer.privateKey, {
    ...fields,
    key_id: signer.keyId,
    role_at_signing: "system",
  });
};

/**
 * Verifies a `gate_passed` signature row against the service public key (SPKI DER base64).
 * Returns `true` only when the row binds the event's hash, the `system` role and the `EdDSA` alg,
 * and the detached JWS verifies. Never throws: a malformed JWS, a bad public key or any crypto
 * failure is a `false`, so a caller can treat verification as a plain boolean.
 */
export const verifyGatePassed = (event: EventRow, signature: SignatureRow, publicKey: string): boolean => {
  if (signature.signed_hash !== eventHash(event)) return false;
  if (signature.role_at_signing !== "system") return false;
  if (signature.alg !== "EdDSA") return false;
  try {
    const value = detachedSignature(signature);
    return VERIFIERS.EdDSA!(publicKey, jwsSigningInput(event, signature), value) === true;
  } catch {
    return false;
  }
};


/**
 * Verifies a `route_fallback` signature row against the service public key (SPKI DER base64).
 * Returns `true` only when the row binds the event's hash, the `system` role and the `EdDSA` alg,
 * and the detached JWS verifies. Never throws: a malformed JWS, a bad public key or any crypto
 * failure is a `false`, so a caller can treat verification as a plain boolean.
 */
export const verifyRouteFallback = (event: EventRow, signature: SignatureRow, publicKey: string): boolean => {
  if (signature.signed_hash !== eventHash(event)) return false;
  if (signature.role_at_signing !== "system") return false;
  if (signature.alg !== "EdDSA") return false;
  try {
    const value = detachedSignature(signature);
    return VERIFIERS.EdDSA!(publicKey, jwsSigningInput(event, signature), value) === true;
  } catch {
    return false;
  }
};
