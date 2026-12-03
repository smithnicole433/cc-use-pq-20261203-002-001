import { checkpointPage, declareCheckpoint, oneCheckpoint } from '../evidence/checkpoints.js';
import { buildExport, fetchExport } from '../custody/exports.js';
import { getBatch, receiveBatch, streamStatus } from '../evidence/batches.js';
import { remediationStatus } from '../incidents/remediation.js';
import { assessPolicy, assessmentSummary, getAssessment } from '../policy/assessment.js';
import { activatePolicy, cancelSuspension, draftPolicy, getPolicy, listPolicies,
  openSuspension, policyApproval, policyAt } from '../policy/releases.js';
import {
  abortTrial, approveTrial, createTrial, getExpansion, getTrial, listTrials,
  reviewSummary, setTrialRequirements, startTrial, trialDetail
} from '../policy/trial.js';
import {
  applyExpansion, approveExpansion, createTrialReview, getTrialReview, listExpansions,
  listTrialReviews, requestExpansion, trialBasisReport
} from '../policy/trial-review.js';
import { intake, getEvidence, settlePending } from '../evidence/intake.js';
import { caseEvents, changeCase, getCase } from '../incidents/cases.js';
import { auditLog, caseDetails, coverage, listCases, listDecisions, oneDecision, readPage } from '../admission/reports.js';
import { isJournalBusy, StaleJournal } from '../ledger/journal.js';
import { newSite } from '../ledger/projection.js';
import { BusinessError, boundedInteger, conflict, missing, requireShape, scopeKey } from './values.js';

function commandResponse(type, data, status = 200) {
  return { status, value: data, events: [{ type, data }] };
}

function decisionEvents(decisions) {
  return decisions.map(data => ({ type: 'decision.recorded', data }));
}

function receive(ctx, input) {
  const { site, actor, now, revision } = ctx;
  const { replay, entry, decisions } = intake(site, actor.gatewayId, input, now);
  if (replay) {
    return {
      status: 200, events: [],
      value: { replay, entry,
        decision: site.decisions.get(scopeKey(actor.gatewayId, entry.record.id)) ?? null }
    };
  }
  const { record } = entry;
  return {
    status: 201,
    value: { replay: false, entry, decision: record.kind === 'tls' ? decisions.at(-1) : null,
      completedWaiting: decisions.length - (record.kind === 'tls' ? 1 : 0) },
    events: [
      { type: 'evidence.received', data: entry },
      ...decisionEvents(decisions),
      ...caseEvents(site, decisions, revision + 1)
    ]
  };
}

function settle(ctx, input) {
  requireShape(input, [], '补证结算', ['limit']);
  const limit = input.limit === undefined ? 100 : boundedInteger(input.limit, 1, 200, '结算上限');
  const { site, now, revision } = ctx;
  const { decisions, remainingDue } = settlePending(site, now, limit);
  return {
    status: 200,
    events: [...decisionEvents(decisions), ...caseEvents(site, decisions, revision + 1)],
    value: { settled: decisions.length, remainingDue }
  };
}

function getExpansionDetail(site, id) {
  const expansion = getExpansion(site, id);
  const trial = site.trials.get(expansion.trialId);
  const review = site.trialReviews.get(expansion.reviewId);
  return {
    ...expansion,
    trial: trial ? {
      id: trial.id, policyId: trial.policyId, description: trial.description,
      status: trial.status, scope: trial.scope, control: trial.control,
      startedAt: trial.startedAt, abortedAt: trial.abortedAt
    } : null,
    review: review ? reviewSummary(review) : null,
    reviewDetail: review ? {
      verdict: review.verdict, satisfied: review.satisfied, blockers: review.blockers,
      window: review.window, requirements: review.requirements,
      pairs: review.pairs, usableBasis: review.usableBasis, remainingBasis: review.remainingBasis
    } : null
  };
}

export const operations = {
  drafts: ({ site, actor, now }, { body }) =>
    commandResponse('policy.drafted', draftPolicy(site, body, actor, now), 201),
  policies: ({ site }) => listPolicies(site),
  policy: ({ site }, { args }) => getPolicy(site, args[0]),
  effective: ({ site, now }) => {
    const policy = policyAt(site, now);
    return { asOf: now, policy };
  },
  assessments: ({ site }, { args }) => assessmentSummary(site, args[0]),
  assessment: ({ site }, { args }) => getAssessment(site, args[0], args[1]),
  assess: ({ site, actor, now, revision }, { args, body }) =>
    commandResponse('policy.assessed', assessPolicy(site, args[0], body, actor, now, revision), 201),
  approve: ({ site, actor, now }, { args, body }) =>
    commandResponse('policy.approved', policyApproval(site, args[0], body, actor, now)),
  activate: ({ site, actor, now }, { args, body }) =>
    commandResponse('policy.activated', activatePolicy(site, args[0], body, actor, now)),
  trials: ({ site }) => listTrials(site),
  createTrial: ({ site, actor, now }, { body }) =>
    commandResponse('trial.created', createTrial(site, body, actor, now), 201),
  trial: ({ site }, { args }) => trialDetail(site, args[0]),
  setTrialRequirements: ({ site, actor, now }, { args, body }) =>
    commandResponse('trial.requirements-set', setTrialRequirements(site, args[0], body, actor, now)),
  approveTrial: ({ site, actor, now }, { args, body }) =>
    commandResponse('trial.approved', approveTrial(site, args[0], body, actor, now)),
  startTrial: ({ site, actor, now }, { args, body }) =>
    commandResponse('trial.started', startTrial(site, args[0], body ?? {}, actor, now)),
  abortTrial: ({ site, actor, now }, { args, body }) =>
    commandResponse('trial.aborted', abortTrial(site, args[0], body, actor, now)),
  createReview: ({ site, actor, now, revision }, { args, body }) =>
    commandResponse('trial-review.created',
      createTrialReview(site, args[0], body, actor, now, revision), 201),
  reviews: ({ site }, { args }) => listTrialReviews(site, args[0]),
  review: ({ site }, { args }) => getTrialReview(site, args[0], args[1]),
  trialBasis: ({ site, now }, { args, query }) => trialBasisReport(site, args[0], query, now),
  requestExpansion: ({ site, actor, now }, { args, body }) =>
    commandResponse('expansion.requested', requestExpansion(site, args[0], body, actor, now), 201),
  trialExpansions: ({ site }, { args }) =>
    listExpansions(site).filter(expansion => expansion.trialId === args[0]),
  trialExpansion: ({ site }, { args }) => {
    const detail = getExpansionDetail(site, args[1]);
    if (detail.trialId !== args[0]) missing('扩大记录不存在');
    return detail;
  },
  approveTrialExpansion: ({ site, actor, now }, { args, body }) =>
    commandResponse('expansion.approved', approveExpansion(site, args[1], body, actor, now)),
  applyTrialExpansion: ({ site, actor, now }, { args, body }) =>
    commandResponse('expansion.applied', applyExpansion(site, args[1], body ?? {}, actor, now)),
  expansions: ({ site }) => listExpansions(site),
  expansion: ({ site }, { args }) => getExpansionDetail(site, args[0]),
  approveExpansion: ({ site, actor, now }, { args, body }) =>
    commandResponse('expansion.approved', approveExpansion(site, args[0], body, actor, now)),
  applyExpansion: ({ site, actor, now }, { args, body }) =>
    commandResponse('expansion.applied', applyExpansion(site, args[0], body ?? {}, actor, now)),
  suspend: ({ site, actor, now }, { body }) =>
    commandResponse('suspension.opened', openSuspension(site, body, actor, now), 201),
  suspensions: ({ site }) => [...site.suspensions.values()],
  resume: ({ site, actor, now }, { args, body }) =>
    commandResponse('suspension.cancelled', cancelSuspension(site, args[0], body, actor, now)),
  receiveBatch: ({ site, actor, now, revision }, { body }) => {
    const { replay, receipt, events, decisions } = receiveBatch(site, actor.gatewayId, body, now);
    return { status: replay ? 200 : 201, value: { replay, receipt },
      events: [...events, ...caseEvents(site, decisions, revision + 1)] };
  },
  batch: ({ site, actor }, { args }) => getBatch(site, actor.gatewayId, args[0]),
  stream: ({ site, actor }) => streamStatus(site, actor.gatewayId),
  declareCheckpoint: ({ site, actor, now }, { body }) => {
    const { checkpoint, replay } = declareCheckpoint(site, actor.gatewayId, body, now);
    return { status: replay ? 200 : 201, value: { replay, checkpoint },
      events: replay ? [] : [{ type: 'evidence.checkpoint-declared', data: checkpoint }] };
  },
  checkpoints: ({ site, actor, now }, { query }) => {
    const { after, limit } = readPage(query);
    return checkpointPage(site, actor.gatewayId, after, limit, now);
  },
  checkpoint: ({ site, actor, now }, { args }) => oneCheckpoint(site, actor.gatewayId, args[0], now),
  gatewayCheckpoint: ({ site, now }, { args }) => oneCheckpoint(site, args[0], args[1], now),
  receive: (ctx, { body }) => receive(ctx, body),
  settle: (ctx, { body }) => settle(ctx, body),
  ownEvidence: ({ site, actor }, { args }) => getEvidence(site, actor.gatewayId, args[0]),
  evidence: ({ site }, { args }) => getEvidence(site, args[0], args[1]),
  decisions: ({ site, catalog }, { query }) => listDecisions(site, query, catalog.gateways),
  decision: ({ site }, { args }) => oneDecision(site, args[0], args[1]),
  issueExport: (ctx, { args, body }) => {
    const { entry, replay } = buildExport(ctx, args[0], args[1], body);
    return { status: replay ? 200 : 201, value: entry.package,
      events: replay ? [] : [{ type: 'custody.issued', data: entry }] };
  },
  fetchExport: ({ site }, { args }) => fetchExport(site, args[0]),
  coverage: ({ site, catalog, now }, { query }) => coverage(site, query, catalog.gateways, now),
  cases: ({ site }, { query }) => listCases(site, query),
  case: ({ site }, { args, query }) => caseDetails(site, args[0], query),
  remediation: ({ site, now }, { args }) => remediationStatus(site, getCase(site, args[0]), now),
  disposition: ({ site, actor, now }, { args, body }) => {
    const event = changeCase(site, args[0], body, actor, now);
    return { status: 200, value: event.data.current, events: [event] };
  },
  audit: ({ site }, { query }) => auditLog(site, query)
};

export function execute(journal, clock, actor, catalog, route, request, signingKey) {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const state = journal.view();
      const now = Math.max(clock(), state.time + (route.write ? 1 : 0));
      const context = {
        now, catalog, actor, signingKey, site: state.sites.get(catalog.id) ?? newSite(), revision: state.revision
      };
      const result = operations[route.operation](context, request);
      if (!route.write) return { status: 200, value: result };
      journal.append({ siteId: catalog.id, actor: actor.id, time: now,
        revision: state.revision, events: result.events });
      return result;
    } catch (error) {
      if (error instanceof StaleJournal) continue;
      if (isJournalBusy(error)) {
        throw new BusinessError(503, 'LEDGER_BUSY', '账本暂时繁忙，可以重试');
      }
      throw error;
    }
  }
  conflict('LEDGER_ADVANCED', '其他写入更新了账本，请重试');
}
