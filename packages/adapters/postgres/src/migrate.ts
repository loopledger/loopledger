// Applies the adapter's migrations, in id order, each exactly once (REQ-PG-002). Run with
// `pnpm db:migrate` against the branch's DATABASE_URL; the service's CI and Railway deploy run it
// before anything reads or appends. Applied steps are recorded in schema_migration, so re-running
// is a no-op. MIGRATION_DATABASE_URL, when set, is the owner connection it uses instead (staging,
// where DATABASE_URL is the restricted runtime login, REQ-PG-007).
import { readdirSync, readFileSync } from "node:fs";
import postgres from "postgres";
import { PROVISION_BI, provisionBi } from "./provision-bi";
import { RUNTIME_LOGIN, RUNTIME_ROLE, provisionRuntimeRole, runtimeRoleGated } from "./runtime-role";

// The migrations this migrator applies live in this adapter's migrations/ directory, plus the
// service directories of the products that use the adapter. Files are sorted by ID across all
// directories — the numbered convention orders correctly no matter which directory a file sits in.
const migrationsDirs = [
  new URL("../migrations/", import.meta.url),
  new URL("../../../../apps/server/infra/migrations/", import.meta.url),
];

// A migration's text lives either in a .sql file or in code. An in-code migration is a .ts module
// beside the .sql files exporting `migration`: { id, text, stagingOnly? }. The id — not a file
// name — is what schema_migration records, so a database that applied a .sql file sees the same id
// when the text moves into code and no-ops, and a fresh database applies the same text in the same
// position. stagingOnly steps run only when the migrator is told the target is staging — the
// package stays generic: what retires what is the product's business, never this file's.
export interface InCodeMigration {
  readonly id: string;
  readonly text: string;
  /** Applied only when the migrator is told the target is staging. */
  readonly stagingOnly?: boolean;
}

export interface MigrateOptions {
  /** Extra in-code migrations, merged with the discovered ones by id; tests use this to pin inputs. */
  readonly inCode?: readonly InCodeMigration[];
  /** The staging flag: true applies stagingOnly steps. Defaults to APP_ENV === "staging". */
  readonly staging?: boolean;
}

const migrationFiles = (): { file: string; url: URL }[] => {
  const seen = new Map<string, URL>();
  const files: { file: string; url: URL }[] = [];
  for (const dir of migrationsDirs) {
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql"))) {
      const dupe = seen.get(file);
      if (dupe !== undefined) throw new Error(`migration ${file} exists in both ${dupe.pathname} and ${dir.pathname}`);
      seen.set(file, dir);
      files.push({ file, url: new URL(file, dir) });
    }
  }
  return files;
};

const isInCodeMigration = (value: unknown): value is InCodeMigration =>
  typeof value === "object" &&
  value !== null &&
  typeof (value as InCodeMigration).id === "string" &&
  typeof (value as InCodeMigration).text === "string";

// Discovers the in-code migration modules in the migration directories: every .ts file that is not
// a test must export a migration. A module that does not is a broken migration, not a silent skip.
const discoveredInCode = async (): Promise<InCodeMigration[]> => {
  const found: InCodeMigration[] = [];
  for (const dir of migrationsDirs) {
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))) {
      const mod = (await import(new URL(file, dir).href)) as { migration?: unknown; default?: unknown };
      const migration = mod.migration ?? mod.default;
      if (!isInCodeMigration(migration)) {
        throw new Error(`in-code migration ${dir.pathname}${file} must export migration: { id, text, stagingOnly? }`);
      }
      found.push(migration);
    }
  }
  return found;
};

// Any constant unique to this migrator. Transaction-scoped, so it also holds through a
// transaction-mode pooler; each step re-checks schema_migration under the lock, so concurrent
// runners (replicas, a pre-deploy step plus the container start) apply each step once.
export const MIGRATION_LOCK_KEY = 4_727_001;

export async function migrate(sql: postgres.Sql, options: MigrateOptions = {}): Promise<string[]> {
  const staging = options.staging ?? process.env["APP_ENV"] === "staging";
  const steps = new Map<string, { id: string; text: string; stagingOnly?: boolean }>();
  const put = (id: string, text: string, stagingOnly: boolean | undefined, from: string) => {
    if (steps.has(id)) throw new Error(`migration ${id} exists twice (${from})`);
    steps.set(id, { id, text, stagingOnly });
  };
  for (const { file, url } of migrationFiles()) put(file, readFileSync(url, "utf8"), undefined, url.pathname);
  for (const migration of [...(await discoveredInCode()), ...(options.inCode ?? [])]) {
    put(migration.id, migration.text, migration.stagingOnly, "in-code");
  }
  const ordered = [...steps.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const applied: string[] = [];
  for (const { id, text, stagingOnly } of ordered) {
    if (stagingOnly === true && !staging) continue;
    const ran = await sql.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(${MIGRATION_LOCK_KEY})`;
      await tx`create table if not exists schema_migration (id text primary key, applied_at timestamptz not null default now())`;
      const [done] = await tx`select 1 from schema_migration where id = ${id}`;
      if (done) return false;
      await tx.unsafe(text);
      await tx`insert into schema_migration (id) values (${id})`;
      return true;
    });
    if (ran) applied.push(id);
  }
  return applied;
}

if (process.argv[1]?.endsWith("migrate.ts")) {
  const url = process.env.MIGRATION_DATABASE_URL || process.env.DATABASE_URL;
  if (!url) {
    console.error("db:migrate: DATABASE_URL is not set; refusing to guess a database");
    process.exit(1);
  }
  if (runtimeRoleGated() && !process.env.MIGRATION_DATABASE_URL) {
    console.error(`db:migrate: ${RUNTIME_ROLE} is set but MIGRATION_DATABASE_URL is not; the runtime login is provisioned as the owner`);
    process.exit(1);
  }
  const sql = postgres(url, { max: 1 });
  try {
    const applied = await migrate(sql);
    if (applied.length === 0) console.log("db:migrate: migrations are up to date");
    for (const id of applied) console.log(`db:migrate: applied ${id}`);
    if (await provisionBi(sql)) console.log(`db:migrate: provisioned the BI view for ${process.env[PROVISION_BI]}`);
    if (await provisionRuntimeRole(sql)) console.log(`db:migrate: provisioned ${RUNTIME_LOGIN} for ${process.env[RUNTIME_ROLE]}`);
  } finally {
    await sql.end();
  }
}
