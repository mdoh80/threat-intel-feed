/* Exercise rolling activity buckets at stable UTC boundaries. */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { buildHourlyBuckets, buildActivityAxisTicks } = require("../activity-chart.js");

const HOUR = 60 * 60 * 1000;
const NOW = Date.UTC(2026, 11, 29, 12, 0, 0);

test("dashboard explains the activity records and hourly grouping", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");
  assert.match(html, /CISA posts and IOC first-seen records per hour \(UTC\)\./);
});

test("keeps activity axis endpoints while spacing labels farther apart on narrow screens", () => {
  const css = fs.readFileSync(path.join(__dirname, "..", "styles.css"), "utf8");
  const narrowRule = css.match(/@media \(max-width:375px\)\s*\{([\s\S]*?)\n\}/)?.[1] || "";
  assert.match(narrowRule, /#activity-axis \.axis-tick:nth-child\(2\)/);
  assert.match(narrowRule, /#activity-axis \.axis-tick:nth-child\(4\)/);
  assert.match(narrowRule, /#activity-axis \.axis-tick:nth-child\(6\)\s*\{display:none\}/);
});

test("returns 24 chronological buckets and retains zero-count hours", () => {
  const buckets = buildHourlyBuckets([{ published: new Date(NOW - HOUR / 2).toISOString() }], NOW);
  assert.equal(buckets.length, 24);
  assert.equal(buckets[0].start, NOW - 24 * HOUR);
  assert.equal(buckets[23].end, NOW);
  assert.equal(buckets[22].count, 0);
  assert.equal(buckets[23].count, 1);
});

test("uses an exclusive 24-hour cutoff and includes the first instant after it", () => {
  const buckets = buildHourlyBuckets([
    { published: new Date(NOW - 24 * HOUR).toISOString() },
    { published: new Date(NOW - 24 * HOUR + 1).toISOString() },
    { first_seen: new Date(NOW).toISOString() },
  ], NOW);
  assert.equal(buckets.reduce((sum, bucket) => sum + bucket.count, 0), 2);
  assert.equal(buckets[0].count, 1);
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

test("builds compact elapsed-time ticks aligned to the rolling UTC window", () => {
  const ticks = buildActivityAxisTicks(NOW);
  assert.deepEqual(ticks.map((tick) => tick.label), ["24h", "20h", "16h", "12h", "8h", "4h", "Now"]);
  assert.deepEqual(ticks.map((tick) => tick.positionPercent), [24, 20, 16, 12, 8, 4, 0].map((hoursAgo) => ((24 - hoursAgo) / 24) * 100));
  assert.equal(ticks[0].timestamp, NOW - 24 * HOUR);
  assert.equal(ticks.at(-1).timestamp, NOW);
});

test("moves tick timestamps and positions with the captured current time", () => {
  const ticks = buildActivityAxisTicks(NOW + HOUR);
  assert.equal(ticks[0].timestamp, NOW - 23 * HOUR);
  assert.equal(ticks.at(-1).timestamp, NOW + HOUR);
  assert.equal(ticks[3].positionPercent, 50);
});
