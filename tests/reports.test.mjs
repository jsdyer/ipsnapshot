import test from "node:test";
import assert from "node:assert/strict";
import { report } from "../integrations/reports.mjs";
test("provider summaries require approval, public IP, matching address and dated evidence", async () => {
  let calls = 0;
  const ip = "8.8.8.8",
    options = {
      key: "test",
      request: async (u, o) => {
        calls++;
        assert.equal(o.method, undefined);
        return Response.json(
          u.includes("greynoise")
            ? { ip, noise: true, last_seen: "2026-01-01" }
            : {
                data: {
                  id: ip,
                  type: "ip_address",
                  attributes: {
                    last_analysis_date: 1750000000,
                    last_analysis_stats: {
                      malicious: 0,
                      suspicious: 1,
                      harmless: 2,
                      undetected: 3,
                    },
                  },
                },
              },
        );
      },
    };
  for (const source of ["greynoise", "virustotal"]) {
    assert.equal(await report(source, ip, options), null);
    assert.equal(
      await report(source, "127.0.0.1", { ...options, approved: true }),
      null,
    );
  }
  assert.equal(calls, 0);
  options.approved = true;
  assert.equal((await report("greynoise", ip, options)).lastSeen, "2026-01-01");
  assert.equal((await report("virustotal", ip, options)).counts.undetected, 3);
  assert.equal(await report("virustotal", "1.1.1.1", options), null);
  assert.equal(
    await report("greynoise", ip, {
      ...options,
      request: async () => new Response("", { status: 429 }),
    }),
    null,
  );
});
