// Write cost of POST /v1/ingest. D1 bills one row written per table row plus
// one per index entry touched, and the sensor resends every host and service
// on each 30 s flush, so an unchanged host or service must cost nothing. A row
// is rewritten only when a stored value would change or when last_seen has
// advanced by the resolution (LAST_SEEN_RESOLUTION_MINUTES in src/index.ts).
//
// Measured with D1's own meta.rows_written, not inferred from the SQL. The
// Worker is called directly with a metering wrapper around the real D1
// binding, so every statement still runs against local D1 in workerd.

import { applyD1Migrations, createExecutionContext, env } from "cloudflare:test";
import { beforeAll, describe, expect, test } from "vitest";
import worker from "../src/index";

const INGEST_TOKEN = "test-ingest-token";
// Mirrors LAST_SEEN_RESOLUTION_MINUTES in src/index.ts.
const RESOLUTION_MS = 5 * 60_000;
const T0 = Date.parse("2026-12-15T10:00:00.000Z");

beforeAll(async () => {
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
});

// Go marshals time.Time as RFC 3339 with up to nine fractional digits.
function goTime(ms: number): string {
  return new Date(ms).toISOString().replace("Z", "456789Z");
}

type Writes = Record<string, number>;

// Forwards to the real binding and sums meta.rows_written per target table.
// ingest() only calls prepare(), bind(), and batch().
function metered(db: D1Database): { db: D1Database; writes: Writes } {
  const tableOf = new WeakMap<D1PreparedStatement, string>();
  const writes: Writes = {};
  const wrapper = {
    prepare(sql: string) {
      const stmt = db.prepare(sql);
      const table = /INSERT INTO (\w+)/.exec(sql)?.[1] ?? "unknown";
      const bind = stmt.bind.bind(stmt);
      stmt.bind = (...values: unknown[]) => {
        const bound = bind(...values);
        tableOf.set(bound, table);
        return bound;
      };
      return stmt;
    },
    async batch(stmts: D1PreparedStatement[]) {
      const results = await db.batch(stmts);
      results.forEach((r, i) => {
        const table = tableOf.get(stmts[i]) ?? "unknown";
        writes[table] = (writes[table] ?? 0) + r.meta.rows_written;
      });
      return results;
    },
  };
  return { db: wrapper as unknown as D1Database, writes };
}

async function upload(batch: unknown): Promise<Writes> {
  const m = metered(env.DB);
  const res = await worker.fetch(
    new Request("https://sniffer.test/v1/ingest", {
      method: "POST",
      headers: { Authorization: `Bearer ${INGEST_TOKEN}` },
      body: JSON.stringify(batch),
    }),
    { ...env, DB: m.db },
    createExecutionContext(),
  );
  expect(res.status).toBe(204);
  return { hosts: 0, services: 0, flows: 0, names: 0, ...m.writes };
}

// One flush from a busy sensor, sized like production: about 150 hosts, 30
// services, 17 flows, and 33 names. Optional strings are omitted when empty,
// as Go's omitempty does.
function flush(sensor: string, lastSeenMs: number) {
  const seen = goTime(lastSeenMs);
  const first = goTime(T0 - 3_600_000);
  const window = goTime(Math.floor(lastSeenMs / 60_000) * 60_000);
  const hex = (n: number) => n.toString(16).padStart(2, "0");
  return {
    sensor: { id: sensor, hostname: "andy", os: "linux", arch: "arm64", version: "test" },
    sent_at: seen,
    hosts: Array.from({ length: 150 }, (_, i) => ({
      mac: `02:00:00:00:00:${hex(i)}`,
      ip: `192.168.50.${i + 10}`,
      hostname: i % 3 === 0 ? `host-${i}.lan` : undefined,
      vendor: i % 2 === 0 ? "Raspberry Pi" : undefined,
      sources: i % 4 === 0 ? ["arp", "dns"] : ["arp"],
      first_seen: first,
      last_seen: seen,
    })),
    services: Array.from({ length: 30 }, (_, i) => ({
      ip: `192.168.50.${i + 10}`,
      port: [22, 80, 443][i % 3],
      proto: "tcp",
      name: ["ssh", "http", "https"][i % 3],
      banner: i % 5 === 0 ? "nginx" : undefined,
      first_seen: first,
      last_seen: seen,
    })),
    flows: Array.from({ length: 17 }, (_, i) => ({
      src_ip: `192.168.50.${i + 10}`,
      dst_ip: "1.1.1.1",
      src_port: 50_000 + i,
      dst_port: 443,
      proto: "tcp",
      packets: 3,
      bytes: 900,
      window_start: window,
      first_seen: seen,
      last_seen: seen,
    })),
    names: Array.from({ length: 33 }, (_, i) => ({
      qname: `name-${i}.example`,
      qtype: "A",
      answer: `203.0.113.${i}`,
      client_ip: "192.168.50.10",
      count: 2,
      first_seen: seen,
      last_seen: seen,
    })),
  };
}

// One host and one service, for checking a single field at a time.
function single(sensor: string, opts: {
  lastSeen?: number;
  firstSeen?: number;
  hostname?: string;
  name?: string;
  banner?: string;
} = {}) {
  const seen = goTime(opts.lastSeen ?? T0);
  const first = goTime(opts.firstSeen ?? T0 - 3_600_000);
  return {
    sensor: { id: sensor },
    hosts: [{
      mac: "02:00:00:00:01:01",
      ip: "192.168.50.200",
      hostname: opts.hostname,
      vendor: "Raspberry Pi",
      sources: ["arp"],
      first_seen: first,
      last_seen: seen,
    }],
    services: [{
      ip: "192.168.50.200",
      port: 22,
      proto: "tcp",
      name: opts.name,
      banner: opts.banner,
      first_seen: first,
      last_seen: seen,
    }],
  };
}

async function hostRow(sensor: string) {
  return env.DB.prepare(`SELECT * FROM hosts WHERE sensor_id = ?`).bind(sensor).first<Record<string, string>>();
}

async function serviceRow(sensor: string) {
  return env.DB.prepare(`SELECT * FROM services WHERE sensor_id = ?`).bind(sensor).first<Record<string, string>>();
}

describe("unchanged hosts and services are not rewritten", () => {
  test("an identical second upload writes no host or service rows", async () => {
    const batch = flush("w-identical", T0);
    const first = await upload(batch);
    // Positive control: the meter sees the first upload's inserts.
    expect(first.hosts).toBeGreaterThanOrEqual(150);
    expect(first.services).toBeGreaterThanOrEqual(30);

    const second = await upload(batch);
    expect(second.hosts).toBe(0);
    expect(second.services).toBe(0);
    // Flows and names are deltas and still land on every upload.
    expect(second.flows).toBeGreaterThan(0);
    expect(second.names).toBeGreaterThan(0);
    const names = await env.DB.prepare(`SELECT SUM(count) AS total FROM names WHERE sensor_id = ?`)
      .bind("w-identical")
      .first<{ total: number }>();
    expect(names?.total).toBe(2 * 33 * 2);
  });

  test("last_seen advancing by less than the resolution writes nothing", async () => {
    await upload(flush("w-within", T0));
    const later = await upload(flush("w-within", T0 + RESOLUTION_MS - 1));
    expect(later.hosts).toBe(0);
    expect(later.services).toBe(0);
    expect((await hostRow("w-within"))?.last_seen).toBe(goTime(T0));
  });
});

describe("real changes still update the row", () => {
  test("last_seen advancing by the resolution updates host and service", async () => {
    await upload(single("w-past"));
    const later = await upload(single("w-past", { lastSeen: T0 + RESOLUTION_MS }));
    expect(later.hosts).toBeGreaterThan(0);
    expect(later.services).toBeGreaterThan(0);
    expect((await hostRow("w-past"))?.last_seen).toBe(goTime(T0 + RESOLUTION_MS));
    expect((await serviceRow("w-past"))?.last_seen).toBe(goTime(T0 + RESOLUTION_MS));
  });

  test("a changed hostname updates the host; an omitted one changes nothing", async () => {
    await upload(single("w-hostname", { hostname: "old.lan" }));
    const renamed = await upload(single("w-hostname", { hostname: "new.lan" }));
    expect(renamed.hosts).toBeGreaterThan(0);
    expect((await hostRow("w-hostname"))?.hostname).toBe("new.lan");

    // An empty hostname keeps the stored one, so it is not a change.
    const omitted = await upload(single("w-hostname"));
    expect(omitted.hosts).toBe(0);
    expect((await hostRow("w-hostname"))?.hostname).toBe("new.lan");
  });

  test("a changed service name or banner updates the service", async () => {
    await upload(single("w-service", { name: "ssh" }));
    const named = await upload(single("w-service", { name: "sftp" }));
    expect(named.services).toBeGreaterThan(0);
    const bannered = await upload(single("w-service", { name: "sftp", banner: "OpenSSH_9.6" }));
    expect(bannered.services).toBeGreaterThan(0);
    const row = await serviceRow("w-service");
    expect(row?.name).toBe("sftp");
    expect(row?.banner).toBe("OpenSSH_9.6");
  });
});

describe("first_seen keeps the earliest value", () => {
  test("a later first_seen, as after a sensor restart, never replaces it", async () => {
    await upload(single("w-restart"));
    await upload(single("w-restart", { firstSeen: T0 + RESOLUTION_MS, lastSeen: T0 + RESOLUTION_MS }));
    expect((await hostRow("w-restart"))?.first_seen).toBe(goTime(T0 - 3_600_000));
    expect((await serviceRow("w-restart"))?.first_seen).toBe(goTime(T0 - 3_600_000));
    expect((await hostRow("w-restart"))?.last_seen).toBe(goTime(T0 + RESOLUTION_MS));
  });

  test("an earlier first_seen lowers it, even within the resolution", async () => {
    await upload(single("w-earlier"));
    const earlier = await upload(single("w-earlier", { firstSeen: T0 - 7_200_000 }));
    expect(earlier.hosts).toBeGreaterThan(0);
    expect(earlier.services).toBeGreaterThan(0);
    expect((await hostRow("w-earlier"))?.first_seen).toBe(goTime(T0 - 7_200_000));
    expect((await serviceRow("w-earlier"))?.first_seen).toBe(goTime(T0 - 7_200_000));
  });
});
