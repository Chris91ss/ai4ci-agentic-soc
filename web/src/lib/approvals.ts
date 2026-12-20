import type { Action, Alert, EntityDetail } from "./types";

export function waitingQueue(actions: Action[], except?: string) {
  return actions
    .filter((a) => a.status === "pending_approval" && a.action_id !== except)
    .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at) || a.action_id.localeCompare(b.action_id));
}

export function targetEntity(action: Action) {
  const kind = action.type === "isolate_host" ? "host" : action.type === "block_ip" ? "ip" : "user";
  return `${kind}:${action.target}`;
}

/** Only the requester's citations or a direct target match known at the time of the request.
 * A merged incident can contain unrelated targets as well as later alerts. */
export function supportingAlerts(action: Action, alerts: Alert[]) {
  const cited = new Set(action.evidence_ids);
  const field = action.type === "isolate_host" ? "hosts" : action.type === "block_ip" ? "ips" : "users";
  const ranked = alerts
    .map((alert) => ({ alert, cited: cited.has(alert.alert_id), direct: alert.entities[field].includes(action.target) }))
    .filter(({ alert, cited, direct }) => alert.summary && (cited || (direct && Date.parse(alert.created_at) <= Date.parse(action.created_at))))
    .sort((a, b) => Number(b.direct) - Number(a.direct) || Number(b.cited) - Number(a.cited) || b.alert.score - a.alert.score);
  const seen = new Set<string>();
  return ranked.filter(({ alert }) => {
    if (seen.has(alert.summary)) return false;
    seen.add(alert.summary);
    return true;
  }).slice(0, 3);
}

export function actionImpact(type: Action["type"], host?: EntityDetail["host"]) {
  switch (type) {
    case "isolate_host":
      return {
        approve: host?.role === "file"
          ? "Disconnects the file server and its shared drives. Only EDR traffic continues."
          : host?.kind === "server"
            ? "Disconnects the server and its network services. Only EDR traffic continues."
            : "Disconnects this host from the network, including legitimate connections. Only EDR traffic continues.",
        reject: "No isolation. If the host is compromised, it can still communicate over the network.",
      };
    case "block_ip":
      return {
        approve: "Drops traffic to and from this address at the perimeter, including anyone sharing it.",
        reject: "No new block. Traffic from this address can continue, including further sign-in attempts.",
      };
    case "revoke_sessions":
      return {
        approve: "Ends the account's sessions and requires a fresh sign-in. The account stays enabled.",
        reject: "Existing sessions stay valid, including any held by someone else.",
      };
    case "disable_account":
      return {
        approve: "Prevents new sign-ins, including legitimate work that depends on this account.",
        reject: "The account stays enabled. Anyone with valid credentials could sign in.",
      };
    case "none":
      return { approve: "No containment requested.", reject: "No change." };
  }
}
