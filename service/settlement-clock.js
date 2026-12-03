import { execute } from './operations.js';

const PERIOD = 2500;
const LIMIT = 100;
const CLEARANCE = 10;
const ROUTE = { operation: 'settle', write: true };
const SYSTEM = { id: 'settlement-clock' };

export function settleCycle(journal, catalog, clock, limit = CLEARANCE) {
  const cutoff = Math.max(clock(), journal.view().time);
  const ordered = [];
  const state = journal.view();
  for (const [siteId, site] of state.sites) {
    if (!catalog.has(siteId)) continue;
    let oldest = Infinity;
    for (const decision of site.pending.values()) oldest = Math.min(oldest, decision.deadline);
    if (oldest <= cutoff) ordered.push({ siteId, oldest });
  }
  ordered.sort((a, b) => a.oldest - b.oldest || a.siteId.localeCompare(b.siteId));
  const results = [];
  for (const { siteId } of ordered.slice(0, limit)) {
    const { value } = execute(journal, clock, SYSTEM, catalog.get(siteId), ROUTE, { body: { limit: LIMIT } });
    results.push({ siteId, ...value });
  }
  return results;
}

export function startSettlementClock(journal, catalog, { clock = Date.now, logger = console.error } = {}) {
  const timer = setInterval(() => {
    try {
      settleCycle(journal, catalog, clock);
    } catch (error) {
      logger(error);
    }
  }, PERIOD);
  timer.unref();
  return () => clearInterval(timer);
}
