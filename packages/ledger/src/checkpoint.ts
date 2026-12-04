// The log checkpoint (issue #347): a short summary a second party can keep and later re-derive from any copy of
// the log prefix, so a dispute about the early events doesn't depend on the whole log. Pure and synchronous, on the
// same hashing path as the root itself (REQ-LEDGER-011).
import type { EventRow } from "@loopledger/ports";
import { merkleRoot } from "./crypto";

/** What `checkpointOf` computes over a log: the prefix length, its last event and its Merkle root. */
export type Checkpoint = {
  event_count: number;
  last_event_id: string | null;
  merkle_root: string;
};

/** The checkpoint of a log: the event count, the last event's id (`null` for an empty log) and the Merkle root. */
export const checkpointOf = (events: readonly EventRow[]): Checkpoint => ({
  event_count: events.length,
  last_event_id: events.length === 0 ? null : events[events.length - 1]!.event_id,
  merkle_root: merkleRoot(events),
});

/**
 * Verifies a checkpoint against a log: the first `event_count` events must carry the checkpoint's `last_event_id` and
 * `merkle_root`. Events appended after the checkpoint never fail it; a log that lost or changed a checkpointed event,
 * moved one, or is shorter than the checkpoint does. A malformed checkpoint is refused, never normalized. The result
 * carries a static reason, never event data.
 */
export const verifyCheckpoint = (events: readonly EventRow[], checkpoint: Checkpoint): { ok: true } | { ok: false; reason: string } => {
  if (typeof checkpoint !== "object" || checkpoint === null) return { ok: false, reason: "the checkpoint is not an object" };
  if (typeof checkpoint.event_count !== "number" || !Number.isInteger(checkpoint.event_count) || checkpoint.event_count < 0)
    return { ok: false, reason: "the checkpoint's event_count is not a non-negative integer" };
  if (typeof checkpoint.last_event_id !== "string" && checkpoint.last_event_id !== null)
    return { ok: false, reason: "the checkpoint's last_event_id is neither a string nor null" };
  if (typeof checkpoint.merkle_root !== "string") return { ok: false, reason: "the checkpoint's merkle_root is not a string" };
  if (events.length < checkpoint.event_count) return { ok: false, reason: "the log is shorter than the checkpointed event_count" };
  const prefix = checkpointOf(events.slice(0, checkpoint.event_count));
  if (prefix.last_event_id !== checkpoint.last_event_id) return { ok: false, reason: "the checkpointed prefix ends at a different event" };
  if (prefix.merkle_root !== checkpoint.merkle_root) return { ok: false, reason: "the checkpointed prefix has a different Merkle root" };
  return { ok: true };
};
