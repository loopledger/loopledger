// J-gate pre-flight checklist (docs/kickoff/JURISDICTION.md capability 4, minus event-scope inputs):
// one verdict per site-side category, in CATEGORIES order. Conservative default: anything unverified
// or missing reads as needing review, never as clear — a draft-only, not-yet-effective or empty
// category can never be mistaken for one that is safe to scope against.
import { CATEGORIES, CONFIDENCE, STATUSES, type CorpusEntry } from "./index.js";

export type PreflightVerdict = "rule_in_force" | "unverified" | "no_rule";

export interface PreflightRule {
  rule: string;
  pinpoint_citation: string | null;
  confidence: (typeof CONFIDENCE)[number];
  effective_from: string | null;
  status: (typeof STATUSES)[number];
}

export interface PreflightItem {
  category: Category;
  verdict: PreflightVerdict;
  rules: PreflightRule[];
}

export type Category = CorpusEntry["category"];

// Dates are compared lexicographically, which is only sound for ISO YYYY-MM-DD strings; a
// non-conforming date counts as not in force (the conservative direction). A null effective_from
// on a verified or active entry means no start date is known — it counts as in force.
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

const isInForce = (entry: CorpusEntry, onDate: string): boolean =>
  (entry.status === "verified" || entry.status === "active") &&
  (entry.effective_from === null ||
    (ISO_DATE.test(entry.effective_from) && ISO_DATE.test(onDate) && entry.effective_from <= onDate));

// Listed rules copy the entry's fields verbatim — preflight never edits or rewrites rule text.
const toRule = (entry: CorpusEntry): PreflightRule => ({
  rule: entry.rule,
  pinpoint_citation: entry.pinpoint_citation,
  confidence: entry.confidence,
  effective_from: entry.effective_from,
  status: entry.status,
});

// Pure: entries are passed in, nothing is read from disk (same separation as validateEntry).
export const preflight = (entries: readonly CorpusEntry[], onDate: string): PreflightItem[] =>
  CATEGORIES.map((category): PreflightItem => {
    // Superseded entries are filtered out first and never influence any verdict.
    const candidates = entries.filter((e) => e.category === category && e.status !== "superseded");
    const inForce = candidates.filter((e) => isInForce(e, onDate));
    if (inForce.length > 0) return { category, verdict: "rule_in_force", rules: inForce.map(toRule) };
    // Everything else that is not superseded — drafts, not-yet-effective entries, and any unknown
    // status a future STATUSES addition might bring — falls to the conservative side.
    if (candidates.length > 0) return { category, verdict: "unverified", rules: candidates.map(toRule) };
    return { category, verdict: "no_rule", rules: [] };
  });

// The compiler checks this against the verdict type, so it cannot drift stale the way a
// string-set membership test could.
export const needsReview = (item: PreflightItem): boolean => item.verdict !== "rule_in_force";
