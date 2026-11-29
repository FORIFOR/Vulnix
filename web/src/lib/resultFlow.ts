import type { EvidenceStatus, Finding, Severity } from "./types";

/** What a finding asks of the site owner. Derived only from severity and evidence. */
export const ACTIONS = ["priority", "planned", "needs_check", "resolved", "reference"] as const;
export type FindingAction = (typeof ACTIONS)[number];
export const ACTION_LABEL: Record<FindingAction, string> = {
  priority: "優先して修正",
  planned: "計画的に修正",
  needs_check: "追加の確認が必要",
  resolved: "再現せず（修正を確認）",
  reference: "参考情報",
};
// plain words: how much harm a finding can do if it is real
export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "影響 特大", high: "影響 大", medium: "影響 中", low: "影響 小", info: "参考",
};
// plain words for the chart; the finding cards keep the exact evidence terms
const EVIDENCE_FLOW_LABEL: Record<EvidenceStatus, string> = {
  proven: "悪用できることを確認", detected: "設定を確認（悪用は未確認）", candidate: "可能性あり（未確認）",
  not_reproduced: "再現せず", incomplete: "確認できず", fixture: "デモ資料",
};
const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const EVIDENCE_ORDER: EvidenceStatus[] = ["proven", "detected", "candidate", "incomplete", "not_reproduced", "fixture"];

export function findingAction(f: Pick<Finding, "severity" | "evidence_status">): FindingAction {
  if (f.evidence_status === "not_reproduced") return "resolved";
  if (f.severity === "info" || !SEVERITY_ORDER.includes(f.severity)) return "reference";
  // nothing observed yet: never presented as something to fix
  if (f.evidence_status === "candidate" || f.evidence_status === "incomplete" || f.evidence_status === "fixture") return "needs_check";
  return f.severity === "critical" || f.severity === "high" ? "priority" : "planned";
}

export type FlowFilter = { severity?: Severity; evidence?: EvidenceStatus; action?: FindingAction };
export interface FlowNode { name: string; filter: FlowFilter; depth: number; color: string }
export interface FlowLink { source: string; target: string; value: number; filter: FlowFilter }

// Only severity and "fix first" carry color; everything else stays neutral so the
// bands read as one quiet shape and the colored marks stand out.
const NEUTRAL = "#a1a1aa";
const COLORS: Record<string, string> = {
  critical: "#b42335", high: "#d9622b", medium: "#c99a2e", low: "#7c9cc4", info: NEUTRAL,
  proven: NEUTRAL, detected: NEUTRAL, candidate: NEUTRAL, incomplete: NEUTRAL, not_reproduced: "#1f9d6b", fixture: NEUTRAL,
  priority: "#b42335", planned: "#c99a2e", needs_check: NEUTRAL, resolved: "#1f9d6b", reference: NEUTRAL,
};

/** Sankey rows: all findings → severity → evidence → what to do. Only non-zero flows.
 * `compact` (narrow screens) leaves out the evidence column. */
export function resultFlow(rows: Finding[], { compact = false }: { compact?: boolean } = {}) {
  const total = rows.length;
  const root = "見つかった問題";   // the label adds the count
  const nodes = new Map<string, FlowNode>();
  const links = new Map<string, FlowLink>();
  const add = (name: string, node: Omit<FlowNode, "name">) => { if (!nodes.has(name)) nodes.set(name, { name, ...node }); };
  const link = (source: string, target: string, filter: FlowFilter) => {
    const key = `${source}\u0000${target}`;
    const current = links.get(key);
    if (current) current.value++;
    else links.set(key, { source, target, value: 1, filter });
  };
  if (total) add(root, { filter: {}, depth: 0, color: "#3f3f46" });
  for (const f of rows) {
    const sev = SEVERITY_ORDER.includes(f.severity) ? f.severity : "info";
    const ev = EVIDENCE_ORDER.includes(f.evidence_status) ? f.evidence_status : "incomplete";
    const action = findingAction({ severity: sev, evidence_status: ev });
    const sevName = SEVERITY_LABEL[sev];
    const evName = EVIDENCE_FLOW_LABEL[ev];
    const actName = ACTION_LABEL[action];
    add(sevName, { filter: { severity: sev }, depth: 1, color: COLORS[sev] });
    add(actName, { filter: { action }, depth: compact ? 2 : 3, color: COLORS[action] });
    link(root, sevName, { severity: sev });
    if (compact) {
      link(sevName, actName, { severity: sev, action });
    } else {
      add(evName, { filter: { evidence: ev }, depth: 2, color: COLORS[ev] });
      link(sevName, evName, { severity: sev, evidence: ev });
      link(evName, actName, { evidence: ev, action });
    }
  }
  const order = (n: FlowNode) => n.depth * 100 + [...SEVERITY_ORDER, ...EVIDENCE_ORDER, ...ACTIONS]
    .findIndex((k) => (n.filter.severity ?? n.filter.evidence ?? n.filter.action) === k);
  return { total, nodes: [...nodes.values()].sort((a, b) => order(a) - order(b)), links: [...links.values()] };
}

/** The few findings to fix first: priority, then planned, by severity. */
export function priorityFindings(rows: Finding[], limit = 3) {
  const rank = (f: Finding) => ACTIONS.indexOf(findingAction(f)) * 10 + SEVERITY_ORDER.indexOf(f.severity);
  return rows.filter((f) => ["priority", "planned"].includes(findingAction(f))).sort((a, b) => rank(a) - rank(b)).slice(0, limit);
}
