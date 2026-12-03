import { createHash } from 'node:crypto';
import { gatewayCoverage } from '../evidence/checkpoints.js';
import { COHORTS } from './contract.js';
import { conflict, choice, epoch, identifier, invalid, labelText, missing,
  queryNumber, requireShape, scopeKey } from '../service/values.js';
import {
  getTrial, getExpansion, normalizeScope, normalizeRequirements, requirementsDigest,
  scopeCells, scopeDigest, cellKey, resolveRuleAssignment, reviewSummary
} from './trial.js';

const MAX_WINDOW = 7 * 24 * 60 * 60 * 1000;
const MAX_COLLECTED = 4000;

function reviewWindow(raw, now) {
  const from = epoch(raw.from, '核对起点');
  const until = epoch(raw.until, '核对终点');
  if (from >= until || until > now || until - from > MAX_WINDOW) {
    invalid('核对窗口必须已经结束、起点早于终点且最长为 7 天');
  }
  return { from, until };
}

function dedupeCells(cells) {
  const seen = new Set();
  const result = [];
  for (const cell of cells) {
    const key = cellKey(cell.gatewayId, cell.cohort, cell.host);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(cell);
  }
  return result;
}

function pairKey(cohort, host) {
  return cohort + '\u0000' + host;
}

function collectDecisions(site, cells, from, until) {
  const wanted = new Set(cells.map(cell => cellKey(cell.gatewayId, cell.cohort, cell.host)));
  const rows = [];
  for (const decision of site.decisions.values()) {
    if (decision.observedAt < from || decision.observedAt >= until) continue;
    if (!wanted.has(cellKey(decision.gatewayId, decision.cohort, decision.host))) continue;
    if (rows.length === MAX_COLLECTED) {
      conflict('REVIEW_TOO_LARGE', '核对区间包含过多连接，请缩短窗口或缩小范围');
    }
    rows.push(decision);
  }
  return rows.sort((a, b) => a.observedAt - b.observedAt ||
    scopeKey(a.gatewayId, a.evidenceId).localeCompare(scopeKey(b.gatewayId, b.evidenceId)));
}

function timelinePoints(site, trial, from, until) {
  const points = [];
  const add = (at, label) => {
    if (Number.isSafeInteger(at) && at > from && at < until) points.push({ at, label });
  };
  add(trial.startedAt, 'trial-started');
  add(trial.abortedAt, 'trial-aborted');
  for (const expansion of site.expansions.values()) {
    if (expansion.trialId === trial.id) add(expansion.appliedAt, 'expansion-applied:' + expansion.id);
  }
  return points.sort((a, b) => a.at - b.at);
}

function buildSegments(window, points) {
  const segments = [];
  let start = window.from;
  for (const point of points) {
    segments.push({ from: start, until: point.at });
    start = point.at;
  }
  segments.push({ from: start, until: window.until });
  return segments.filter(segment => segment.until > segment.from);
}

function emptyCellReport(cell) {
  return {
    gatewayId: cell.gatewayId, cohort: cell.cohort, host: cell.host,
    key: cellKey(cell.gatewayId, cell.cohort, cell.host),
    observed: 0, allowed: 0, denied: 0, pending: 0, indeterminate: 0,
    usable: 0, unresolved: 0, coverageRatio: 0,
    coverage: null, segments: [], groupChanges: []
  };
}

function analyzeCell(site, cell, rows, segments, window, now) {
  const mine = rows.filter(d => d.gatewayId === cell.gatewayId &&
    d.cohort === cell.cohort && d.host === cell.host);
  const report = emptyCellReport(cell);
  report.key = cellKey(cell.gatewayId, cell.cohort, cell.host);
  for (const d of mine) {
    report.observed += 1;
    report[d.status] = (report[d.status] ?? 0) + 1;
  }
  report.usable = report.allowed + report.denied;
  report.unresolved = report.pending + report.indeterminate;
  const stream = site.streams.get(cell.gatewayId);
  const coverage = gatewayCoverage(stream, window.from, window.until, now);
  report.coverage = coverage;
  report.coverageRatio = (window.until - window.from) > 0
    ? coverage.completeMs / (window.until - window.from) : 0;
  for (const segment of segments) {
    const inSegment = mine.filter(d => d.observedAt >= segment.from && d.observedAt < segment.until);
    if (inSegment.length === 0) continue;
    const midpoint = segment.from;
    const assignment = resolveRuleAssignment(site, cell.gatewayId, cell.cohort, cell.host, midpoint);
    const seg = {
      from: segment.from, until: segment.until, observed: inSegment.length,
      usable: inSegment.filter(d => d.status === 'allowed' || d.status === 'denied').length,
      pending: inSegment.filter(d => d.status === 'pending').length,
      indeterminate: inSegment.filter(d => d.status === 'indeterminate').length,
      regime: assignment.regime, grantId: assignment.grantId, arm: assignment.arm
    };
    report.segments.push(seg);
  }
  // 同一单元在窗口内跨越组别切换点且两侧都有观测时，标记组别变化。
  for (let i = 1; i < report.segments.length; i += 1) {
    const previous = report.segments[i - 1];
    const current = report.segments[i];
    if (previous.observed > 0 && current.observed > 0 &&
        (previous.regime !== current.regime || previous.grantId !== current.grantId)) {
      report.groupChanges.push({
        at: current.from, fromRegime: previous.regime, fromGrantId: previous.grantId,
        toRegime: current.regime, toGrantId: current.grantId
      });
    }
  }
  return report;
}

function analyzeReview(site, trial, { from, until, target, control, requirements, now }) {
  const window = { from, until };
  const targetCells = dedupeCells(scopeCells(target));
  const controlCells = control ? dedupeCells(scopeCells(control)) : [];
  const declaredCells = dedupeCells([
    ...scopeCells(trial.scope),
    ...controlCells,
    ...[...site.expansions.values()]
      .filter(e => e.trialId === trial.id)
      .flatMap(e => scopeCells(e.scope))
  ]);
  const universeCells = dedupeCells([...targetCells, ...declaredCells]);
  const rows = collectDecisions(site, universeCells, from, until);
  const points = timelinePoints(site, trial, from, until);
  const segments = buildSegments(window, points);
  const cellReports = new Map(universeCells.map(cell =>
    [cellKey(cell.gatewayId, cell.cohort, cell.host), analyzeCell(site, cell, rows, segments, window, now)]));

  // 为每条观测附上发生时点的规则组归属（与判定记录同源的时间线解析）。
  const annotated = rows.map(decision => ({
    decision,
    assignment: resolveRuleAssignment(site, decision.gatewayId, decision.cohort,
      decision.host, decision.observedAt)
  }));

  const targetPairs = [...new Set(targetCells.map(c => pairKey(c.cohort, c.host)))]
    .map(key => {
      const [cohort, host] = key.split('\u0000');
      return { key, cohort, host };
    }).sort((a, b) => a.cohort.localeCompare(b.cohort) || a.host.localeCompare(b.host));

  const controlCellKeys = new Set(controlCells.map(cell => cellKey(cell.gatewayId, cell.cohort, cell.host)));
  const pairs = targetPairs.map(pair => {
    const targetReports = targetCells
      .filter(c => pairKey(c.cohort, c.host) === pair.key)
      .map(c => cellReports.get(cellKey(c.gatewayId, c.cohort, c.host)));
    // 配对与覆盖/稳定性核对都严格限定在同学段、同域名；
    // 同一台共享网关上另一学段的组别变化不能替代或污染本学段的判断。
    const pairControlCells = controlCells.filter(c => pairKey(c.cohort, c.host) === pair.key);
    const trialRows = annotated.filter(({ decision, assignment }) =>
      pairKey(decision.cohort, decision.host) === pair.key && assignment.regime === 'trial');
    // 对照臂以本次核对声明的对照单元为准：窗口内被扩大翻转的段按 trial 归属，
    // 翻转前的常规段仍计入对照，绝不把扩大后的新规连接算作旧规对照。
    const controlRows = annotated.filter(({ decision, assignment }) =>
      pairKey(decision.cohort, decision.host) === pair.key &&
      assignment.regime === 'regular' &&
      controlCellKeys.has(cellKey(decision.gatewayId, decision.cohort, decision.host)));
    const summarizeArm = items => {
      const total = items.length;
      const usable = items.filter(({ decision }) =>
        decision.status === 'allowed' || decision.status === 'denied').length;
      const unresolved = items.filter(({ decision }) =>
        decision.status === 'pending' || decision.status === 'indeterminate').length;
      const cellsInArm = [...new Set(items.map(({ decision }) =>
        cellKey(decision.gatewayId, decision.cohort, decision.host)))];
      return {
        total, usable, unresolved,
        unresolvedRatio: total > 0 ? unresolved / total : null,
        cells: cellsInArm.map(key => cellReports.get(key) ?? null).filter(Boolean)
          .map(report => ({ gatewayId: report.gatewayId, cohort: report.cohort, host: report.host,
            observed: report.observed, usable: report.usable, coverageRatio: report.coverageRatio }))
      };
    };
    const trialEvidence = summarizeArm(trialRows);
    const controlEvidence = summarizeArm(controlRows);
    const pairChecks = [];
    const addCheck = (code, pass, message, actual) => pairChecks.push({ code, pass, message, actual });

    // 覆盖要求：本配对的目标单元、对照单元及两臂实际取证网关的完整申报覆盖比例都须达标；
    // 对照单元即使暂时没有任何观测，也要参与覆盖核对（“对照组没上课/网关无覆盖”不能漏判）。
    const coverageSubjects = [...targetReports,
      ...pairControlCells.map(cell => cellReports.get(cellKey(cell.gatewayId, cell.cohort, cell.host))),
      ...trialEvidence.cells.map(c => cellReports.get(cellKey(c.gatewayId, c.cohort, c.host))),
      ...controlEvidence.cells.map(c => cellReports.get(cellKey(c.gatewayId, c.cohort, c.host)))]
      .filter(Boolean);
    const coverageFailures = coverageSubjects
      .filter(report => report.coverageRatio + 1e-9 < requirements.minCoverageRatio)
      .map(report => ({ gatewayId: report.gatewayId, cohort: report.cohort, host: report.host,
        coverageRatio: Number(report.coverageRatio.toFixed(4)) }));
    addCheck('coverage', coverageFailures.length === 0,
      coverageFailures.length === 0 ? '同一时期各网关覆盖满足要求'
        : '存在覆盖不足或申报缺口的网关单元',
      { required: requirements.minCoverageRatio, failures: coverageFailures });

    addCheck('trial_observations', trialEvidence.usable >= requirements.minUsablePerCell,
      trialEvidence.usable >= requirements.minUsablePerCell
        ? '试行组同学段同域名有足够终态连接'
        : '试行组可用终态连接不足，不能以合规率代替覆盖与样本要求',
      { required: requirements.minUsablePerCell, usable: trialEvidence.usable, total: trialEvidence.total });

    addCheck('control_observations', controlEvidence.usable >= requirements.minUsablePerCell,
      controlEvidence.usable >= requirements.minUsablePerCell
        ? '对照组同学段同域名有足够终态连接'
        : '对照组缺少该学段或域名的课堂流量，不能用其他学段替代',
      { required: requirements.minUsablePerCell, usable: controlEvidence.usable, total: controlEvidence.total });

    const unresolvedOk = [trialEvidence, controlEvidence].every(arm =>
      arm.total === 0 ? false : (arm.unresolvedRatio ?? 1) <= requirements.maxUnresolvedRatio + 1e-9);
    addCheck('unresolved_ratio', unresolvedOk,
      unresolvedOk ? '待核与未定连接比例在允许范围内' : '待核或缺证连接占比过高，已有观测不足以决定',
      { requiredMax: requirements.maxUnresolvedRatio,
        trial: trialEvidence.unresolvedRatio, control: controlEvidence.unresolvedRatio });

    if (requirements.requirePairedCohortHost) {
      const paired = trialEvidence.usable > 0 && controlEvidence.usable > 0;
      addCheck('paired_cohort_host', paired,
        paired ? '试行与对照按相同学段和域名配对'
          : '缺少同学段同域名的一侧证据，不得跨学段借用依据',
        { cohort: pair.cohort, host: pair.host,
          trialUsable: trialEvidence.usable, controlUsable: controlEvidence.usable });
    }

    if (requirements.requireStableGroup) {
      const changed = coverageSubjects.filter(report => report.groupChanges.length > 0)
        .flatMap(report => report.groupChanges.map(change => ({
          gatewayId: report.gatewayId, cohort: report.cohort, host: report.host, ...change })));
      addCheck('stable_group', changed.length === 0,
        changed.length === 0 ? '核对窗口内组别归属保持稳定'
          : '窗口内发生过扩大或中止导致组别变化，变化段须分段使用',
        { changes: changed });
    }

    const eligible = pairChecks.every(check => check.pass);
    return {
      cohort: pair.cohort, host: pair.host, eligible,
      reasons: pairChecks.filter(check => !check.pass).map(check => check.code),
      checks: pairChecks,
      targetCells: targetReports.map(report => ({
        gatewayId: report.gatewayId, coverageRatio: Number(report.coverageRatio.toFixed(4)),
        observed: report.observed, usable: report.usable
      })),
      trialEvidence, controlEvidence
    };
  });

  const satisfied = pairs.length > 0 && pairs.every(pair => pair.eligible);
  const blockers = [...new Set(pairs.flatMap(pair =>
    pair.reasons.map(code => pair.cohort + '/' + pair.host + ':' + code)))];

  // 即使整体不满足，也列明仍可用于判断的稳定分段。
  const usableBasis = [...cellReports.values()].flatMap(report =>
    report.segments
      .filter(segment => segment.usable > 0)
      .map(segment => ({ gatewayId: report.gatewayId, cohort: report.cohort, host: report.host,
        from: segment.from, until: segment.until, regime: segment.regime, grantId: segment.grantId,
        usable: segment.usable, observed: segment.observed })))
    .sort((a, b) => a.from - b.from || cellKey(a.gatewayId, a.cohort, a.host).localeCompare(
      cellKey(b.gatewayId, b.cohort, b.host)));

  // 尚未被已生效扩大授予覆盖的申报单元，是下一次审查仍可依靠的范围。
  const remainingBasis = declaredCells
    .filter(cell => resolveRuleAssignment(site, cell.gatewayId, cell.cohort, cell.host, now).regime !== 'trial')
    .map(cell => {
      const report = cellReports.get(cellKey(cell.gatewayId, cell.cohort, cell.host));
      const bestSegment = report?.segments.filter(s => s.usable > 0)
        .sort((a, b) => b.usable - a.usable || (b.until - b.from) - (a.until - a.from))[0] ?? null;
      return {
        gatewayId: cell.gatewayId, cohort: cell.cohort, host: cell.host,
        coverageRatio: Number((report?.coverageRatio ?? 0).toFixed(4)),
        observed: report?.observed ?? 0, usable: report?.usable ?? 0,
        pending: report?.pending ?? 0, indeterminate: report?.indeterminate ?? 0,
        groupChanges: report?.groupChanges ?? [],
        usableSegment: bestSegment ? { from: bestSegment.from, until: bestSegment.until,
          regime: bestSegment.regime, grantId: bestSegment.grantId, usable: bestSegment.usable } : null
      };
    })
    .sort((a, b) => a.cohort.localeCompare(b.cohort) || a.host.localeCompare(b.host) ||
      a.gatewayId.localeCompare(b.gatewayId));

  const digest = createHash('sha256');
  for (const row of rows) {
    digest.update(JSON.stringify({
      gatewayId: row.gatewayId, evidenceId: row.evidenceId, observedAt: row.observedAt,
      cohort: row.cohort, host: row.host, status: row.status, reason: row.reason,
      ruleRegime: row.ruleRegime ?? null, trialId: row.trialId ?? null, grantId: row.grantId ?? null
    }) + '\n');
  }

  return {
    window, target, control, requirements,
    requirementsDigest: requirementsDigest(requirements),
    timeline: points,
    pairs,
    cells: [...cellReports.values()].map(report => ({
      gatewayId: report.gatewayId, cohort: report.cohort, host: report.host,
      observed: report.observed, allowed: report.allowed, denied: report.denied,
      pending: report.pending, indeterminate: report.indeterminate, usable: report.usable,
      unresolved: report.unresolved, coverageRatio: Number(report.coverageRatio.toFixed(4)),
      coverage: report.coverage, segments: report.segments, groupChanges: report.groupChanges
    })),
    usableBasis, remainingBasis,
    satisfied, blockers,
    verdict: satisfied ? 'SATISFIED' : 'INSUFFICIENT',
    samplesDigest: digest.digest('hex'),
    collected: rows.length
  };
}

export function createTrialReview(site, trialId, input, actor, now, revision) {
  requireShape(input, ['id', 'from', 'until'], '试行核对', ['target', 'control', 'requirements']);
  const id = identifier(input.id, '核对记录标识');
  const trial = getTrial(site, trialId);
  if (site.trialReviews.has(id)) conflict('REVIEW_EXISTS', '核对记录标识已经使用');
  if (trial.status !== 'running' && trial.status !== 'aborted') {
    conflict('TRIAL_NOT_STARTED', '试行尚未开始，无法生成同期核对');
  }
  const window = reviewWindow(input, now);
  const target = input.target === undefined ? trial.scope : normalizeScope(input.target, '核对目标范围');
  const control = input.control === undefined ? trial.control
    : (input.control === null ? null : normalizeScope(input.control, '对照范围'));
  const requirements = input.requirements === undefined ? trial.requirements
    : normalizeRequirements(input.requirements);
  const report = analyzeReview(site, trial, { ...window, target, control, requirements, now });
  return {
    id, trialId, actor: actor.id, createdAt: now, sourceRevision: revision,
    ...report
  };
}

export function getTrialReview(site, trialId, id) {
  getTrial(site, trialId);
  const review = site.trialReviews.get(id);
  if (!review || review.trialId !== trialId) missing('试行核对记录不存在');
  return review;
}

export function trialBasisReport(site, trialId, query, now) {
  const trial = getTrial(site, trialId);
  const from = queryNumber(query.from, '窗口起点');
  const until = queryNumber(query.until, '窗口终点');
  if (from >= until || until > now || until - from > MAX_WINDOW) {
    invalid('窗口必须已经结束、起点早于终点且最长为 7 天');
  }
  // 以试行涉及的全部申报单元作为核对目标，输出只读的可判断依据地图。
  const unionTarget = {
    gateways: [...new Set([...scopeCells(trial.scope),
      ...(trial.control ? scopeCells(trial.control) : []),
      ...[...site.expansions.values()].filter(e => e.trialId === trialId).flatMap(e => scopeCells(e.scope))]
      .map(c => c.gatewayId))].sort(),
    cohorts: COHORTS.filter(cohort => [...scopeCells(trial.scope),
      ...(trial.control ? scopeCells(trial.control) : []),
      ...[...site.expansions.values()].filter(e => e.trialId === trialId).flatMap(e => scopeCells(e.scope))]
      .some(c => c.cohort === cohort)),
    hosts: [...new Set([...scopeCells(trial.scope),
      ...(trial.control ? scopeCells(trial.control) : []),
      ...[...site.expansions.values()].filter(e => e.trialId === trialId).flatMap(e => scopeCells(e.scope))]
      .map(c => c.host))].sort()
  };
  const report = analyzeReview(site, trial, { from, until, target: unionTarget,
    control: trial.control, requirements: trial.requirements, now });
  return { trialId, asOf: now, requirements: trial.requirements, ...report };
}

export function requestExpansion(site, trialId, input, actor, now) {
  requireShape(input, ['id', 'scope', 'reviewId'], '扩大申请', ['comment']);
  const id = identifier(input.id, '扩大标识');
  const reviewId = identifier(input.reviewId, '核对记录标识');
  const trial = getTrial(site, trialId);
  if (site.expansions.has(id)) conflict('EXPANSION_EXISTS', '扩大标识已经使用');
  if (trial.status !== 'running') conflict('TRIAL_NOT_RUNNING', '只有进行中的试行可以办理扩大',
    { status: trial.status });
  const review = site.trialReviews.get(reviewId);
  if (!review || review.trialId !== trialId) {
    conflict('REVIEW_NOT_FOUND', '扩大必须引用本试行的同期核对记录');
  }
  const scope = normalizeScope(input.scope, '扩大范围');
  if (scopeDigest(scope) !== scopeDigest(review.target)) {
    conflict('REVIEW_SCOPE_MISMATCH', '扩大范围与核对记录的目标范围不一致，不能借用其他范围的证据',
      { reviewTarget: review.target, requested: scope });
  }
  if (!review.satisfied) {
    conflict('REVIEW_NOT_SATISFIED', '核对记录未满足共同确认的覆盖与可比较性要求',
      { blockers: review.blockers });
  }
  const coveredNow = scopeCells(scope).filter(cell =>
    resolveRuleAssignment(site, cell.gatewayId, cell.cohort, cell.host, now).regime === 'trial');
  return {
    id, trialId, scope, reviewId, requirementsDigest: review.requirementsDigest,
    comment: input.comment === undefined ? null : labelText(input.comment, '扩大说明', 400),
    status: 'requested', requestedBy: actor.id, requestedAt: now,
    approvals: {}, appliedAt: null, appliedBy: null,
    overlapGrantCells: coveredNow.map(cell => ({ ...cell }))
  };
}

export function approveExpansion(site, id, input, actor, now) {
  requireShape(input, ['comment', 'reviewId'], '扩大审批');
  const comment = labelText(input.comment, '审批说明');
  const reviewId = identifier(input.reviewId, '核对记录标识');
  const expansion = getExpansion(site, id);
  choice(actor.role, ['network-review', 'privacy-review'], '审批角色');
  if (expansion.status !== 'requested') {
    conflict('EXPANSION_NOT_REVIEWABLE', '扩大已经办理或不在待审批状态', { status: expansion.status });
  }
  if (reviewId !== expansion.reviewId) {
    conflict('EXPANSION_REVIEW_MISMATCH', '扩大审批必须引用该扩大申请对应的同一套核对证据',
      { reviewId: expansion.reviewId });
  }
  if (expansion.requestedBy === actor.id ||
      Object.values(expansion.approvals).some(approval => approval.actor === actor.id)) {
    forbidden('需要独立审批人');
  }
  if (Object.hasOwn(expansion.approvals, actor.role)) {
    conflict('ALREADY_APPROVED', '该审批职责已签署本次扩大');
  }
  const approvals = {
    ...expansion.approvals,
    [actor.role]: { actor: actor.id, comment, at: now, reviewId }
  };
  const both = ['network-review', 'privacy-review'].every(role => approvals[role]);
  return { ...expansion, approvals, status: both ? 'approved' : 'requested' };
}

export function applyExpansion(site, id, input, actor, now) {
  requireShape(input, [], '扩大办理', ['comment']);
  const expansion = getExpansion(site, id);
  if (expansion.status !== 'approved') {
    conflict('EXPANSION_APPROVALS_REQUIRED', '扩大需要网络和隐私两方针对同一核对证据审批',
      { status: expansion.status, approvals: Object.keys(expansion.approvals) });
  }
  const trial = getTrial(site, expansion.trialId);
  if (trial.status !== 'running') {
    conflict('TRIAL_NOT_RUNNING', '试行已中止，不能再办理扩大；新连接回到常规政策');
  }
  const review = site.trialReviews.get(expansion.reviewId);
  if (!review || !review.satisfied || scopeDigest(review.target) !== scopeDigest(expansion.scope)) {
    conflict('REVIEW_NOT_USABLE', '扩大所依据的核对记录已不可用');
  }
  if (['network-review', 'privacy-review'].some(role =>
    expansion.approvals[role]?.reviewId !== expansion.reviewId)) {
    conflict('EXPANSION_APPROVALS_REQUIRED', '两方审批必须引用同一份核对记录');
  }
  return { ...expansion, status: 'applied', appliedAt: now, appliedBy: actor.id };
}

export function listTrialReviews(site, trialId) {
  getTrial(site, trialId);
  return [...site.trialReviews.values()]
    .filter(review => review.trialId === trialId)
    .sort((a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id))
    .map(reviewSummary);
}

export function listExpansions(site) {
  return [...site.expansions.values()]
    .sort((a, b) => a.requestedAt - b.requestedAt || a.id.localeCompare(b.id))
    .map(expansion => ({
      id: expansion.id, trialId: expansion.trialId, status: expansion.status,
      scope: expansion.scope, reviewId: expansion.reviewId,
      requestedBy: expansion.requestedBy, requestedAt: expansion.requestedAt,
      approvals: Object.keys(expansion.approvals),
      appliedAt: expansion.appliedAt, appliedBy: expansion.appliedBy,
      overlapGrantCells: expansion.overlapGrantCells ?? []
    }));
}
