export type OwnershipMethod = "google_search_console" | "dns_txt" | "well_known" | "meta_tag" | "verification_code";

export type MethodEnvironment = {
  /** the control plane can ask Google Search Console */
  googleOwnership: boolean;
  /** the target is on the HTTPS standard port, where a proof file can be fetched */
  fileProof: boolean;
  /** the server can run a DNS TXT lookup (the release image has no resolver tool) */
  dnsTxtAvailable: boolean;
};

/** Whether this installation can check a proof made this way at all. */
export function methodSupported(id: string, env: MethodEnvironment): boolean {
  if (id === "google_search_console") return env.googleOwnership;
  if (id === "dns_txt") return env.dnsTxtAvailable;
  return env.fileProof;
}

/** The suggested method: Google, then a proof file, then DNS; null when none can be checked. */
export function recommendedOwnershipMethod(env: MethodEnvironment): OwnershipMethod | null {
  const order: OwnershipMethod[] = ["google_search_console", "well_known", "dns_txt"];
  return order.find((id) => methodSupported(id, env)) ?? null;
}
