// Server-only. Each provider needs its own approval. Never initiate scans or submissions.
import { parseIP } from "../web/model.mjs";
export async function report(
  provider,
  input,
  { approved = false, key, request = fetch } = {},
) {
  if (!approved || !key) return null;
  const target = parseIP(input);
  if (!target?.public) return null;
  const ip = target.address;
  const grey = provider === "greynoise";
  if (grey ? target.version !== 4 : provider !== "virustotal") return null;
  const endpoint = grey
    ? "https://api.greynoise.io/v3/community/"
    : "https://www.virustotal.com/api/v3/ip_addresses/";
  try {
    const r = await request(endpoint + encodeURIComponent(ip), {
      headers: { [grey ? "key" : "x-apikey"]: key, Accept: "application/json" },
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(8000),
    });
    if (!r.ok) return null;
    const data = await r.json(),
      retrieved = new Date().toISOString();
    if (grey) {
      if (
        data.ip !== ip ||
        typeof data.noise !== "boolean" ||
        !/^\d{4}-\d\d-\d\d$/.test(data.last_seen) ||
        !Number.isFinite(Date.parse(data.last_seen))
      )
        return null;
      return {
        provider: "GreyNoise",
        url: "https://viz.greynoise.io/ip/" + ip,
        scanningObserved: data.noise,
        lastSeen: data.last_seen,
        retrieved,
      };
    }
    if (data.data?.id !== ip || data.data.type !== "ip_address") return null;
    const { last_analysis_date: stamp, last_analysis_stats: stats } =
      data.data.attributes;
    if (!Number.isSafeInteger(stamp) || stamp <= 0) return null;
    const counts = {};
    for (const k of ["malicious", "suspicious", "harmless", "undetected"]) {
      if (!Number.isSafeInteger(stats[k]) || stats[k] < 0) return null;
      counts[k] = stats[k];
    }
    return {
      provider: "VirusTotal",
      url: "https://www.virustotal.com/gui/ip-address/" + ip,
      counts,
      analysed: new Date(stamp * 1000).toISOString(),
      retrieved,
    };
  } catch {
    return null;
  }
}
