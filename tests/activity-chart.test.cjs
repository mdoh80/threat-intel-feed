/* Exercise rolling activity buckets at stable UTC boundaries. */
const test = require("node:test");
const assert = require("node:assert/strict");
const { buildHourlyBuckets } = require("../activity-chart.js");

const HOUR = 60 * 60 * 1000;
const NOW = Date.UTC(2026, 11, 29, 12, 0, 0);

test("returns 24 chronological buckets and retains zero-count hours", () => {
  const buckets = buildHourlyBuckets([{ published: new Date(NOW - HOUR / 2).toISOString() }], NOW);
  assert.equal(buckets.length, 24);
  assert.equal(buckets[0].start, NOW - 24 * HOUR);
  assert.equal(buckets[23].end, NOW);
  assert.equal(buckets[22].count, 0);
  assert.equal(buckets[23].count, 1);
});

test("counts the exact 24-hour cutoff as outside and now as inside", () => {
  const buckets = buildHourlyBuckets([
    { published: new Date(NOW - 24 * HOUR).toISOString() },
    { first_seen: new Date(NOW).toISOString() },
  ], NOW);
  assert.equal(buckets.reduce((sum, bucket) => sum + bucket.count, 0), 1);
  assert.equal(buckets[23].count, 1);
});

test("ignores future, missing, and invalid timestamps", () => {
  const buckets = buildHourlyBuckets([
    { published: new Date(NOW + 1).toISOString() },
    { published: "not a timestamp" },
    {},
  ], NOW);
  assert.equal(buckets.reduce((sum, bucket) => sum + bucket.count, 0), 0);
});

test("uses first_seen when published is absent", () => {
  const buckets = buildHourlyBuckets([{ first_seen: new Date(NOW - 3 * HOUR).toISOString() }], NOW);
  assert.equal(buckets[21].count, 1);
});
