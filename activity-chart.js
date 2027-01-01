/* Build the rolling UTC hour buckets used by the activity chart. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.ThreatActivityChart = api;
})(globalThis, function () {
  const HOUR_MS = 60 * 60 * 1000;
  const WINDOW_MS = 24 * HOUR_MS;
  const TICK_HOURS = [24, 20, 16, 12, 8, 4, 0];

  function buildHourlyBuckets(items, now = Date.now()) {
    const windowStart = now - WINDOW_MS;
    const buckets = Array.from({ length: 24 }, (_, index) => ({
      start: windowStart + index * HOUR_MS,
      end: windowStart + (index + 1) * HOUR_MS,
      count: 0,
    }));

    for (const item of items) {
      const rawTimestamp = item.published || item.first_seen;
      const timestamp = Date.parse(rawTimestamp);
      // The rolling window is (now - 24 hours, now]: exclude the exact cutoff and future events.
      if (!Number.isFinite(timestamp) || timestamp <= windowStart || timestamp > now) continue;

      const index = Math.min(23, Math.floor((timestamp - windowStart) / HOUR_MS));
      buckets[index].count += 1;
    }
    return buckets;
  }

  function buildActivityAxisTicks(now = Date.now()) {
    return TICK_HOURS.map((hoursAgo) => ({
      label: hoursAgo ? `${hoursAgo}h` : "Now",
      timestamp: now - hoursAgo * HOUR_MS,
      positionPercent: ((24 - hoursAgo) / 24) * 100,
    }));
  }

  return { buildHourlyBuckets, buildActivityAxisTicks };
});
