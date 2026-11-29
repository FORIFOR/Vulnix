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

const COLORS: Record<string, string> = {
  critical: "#b42335", high: "#d9622b", medium: "#d9a21b", low: "#4f8fd1", info: "#9aa1ad",
  proven: "#7a2be2", detected: "#3f63d8", candidate: "#9aa1ad", incomplete: "#b7bcc6", not_reproduced: "#1f9d6b", fixture: "#c6cad2",
  priority: "#b42335", planned: "#d9a21b", needs_check: "#7b8494", resolved: "#1f9d6b", reference: "#aab0bb",
};

/** Sankey rows: all findings → severity → evidence → what to do. Only non-zero flows. */
export function resultFlow(rows: Finding[]) {
  const total = rows.length;
  const root = `問題 ${total}件`;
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
    add(evName, { filter: { evidence: ev }, depth: 2, color: COLORS[ev] });
    add(actName, { filter: { action }, depth: 3, color: COLORS[action] });
    link(root, sevName, { severity: sev });
    link(sevName, evName, { severity: sev, evidence: ev });
    link(evName, actName, { evidence: ev, action });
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
