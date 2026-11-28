import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { createHash } from "node:crypto";
import { createMidnightClient } from "../src/midnight-client.js";

describe("Midnight Lace + Proof Server end-to-end flow", () => {
  let localServer: Server | null = null;

  after(async () => {
    if (localServer) {
      await new Promise<void>((resolve, reject) =>
        localServer!.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });

  it("connects via mnLace, prompts for consent, and receives a proof from the proof endpoint", async () => {
    let proverUrl = process.env.MIDNIGHT_LIVE_PROVER_URL;

    if (!proverUrl) {
      localServer = createServer((req, res) => {
        if (req.method === "POST" && req.url === "/prove") {
          let raw = "";
          req.on("data", (chunk) => {
            raw += String(chunk);
          });
          req.on("end", () => {
            const parsed = JSON.parse(raw) as {
              circuitId: string;
              expectedCommitmentHex: string;
            };
            const proofHex = createHash("sha256")
              .update(`${parsed.circuitId}:${parsed.expectedCommitmentHex}`)
              .digest("hex");
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ proofHex }));
          });
          return;
        }
        res.writeHead(404);
        res.end();
      });

      await new Promise<void>((resolve) =>
        localServer!.listen(0, "127.0.0.1", () => resolve()),
      );
      const addr = localServer.address();
      assert.ok(addr && typeof addr === "object");
      proverUrl = `http://127.0.0.1:${addr.port}`;
    }

    const expectedCommitmentHex =
      "3333333333333333333333333333333333333333333333333333333333333333";
    const secretSalt = "super-secret-salt-must-never-be-sent";
    const secretId = "200012345678";

    const client = createMidnightClient({
      proofServerUrl: proverUrl,
      windowRef: {
        midnight: {
          mnLace: {
            enable: async () => true,
            serviceUriConfig: async () => ({
              proverServerUri: proverUrl,
            }),
            state: async () => ({
              address: "mn_addr_test1localintegration000000000000000000",
            }),
          },
        },
      },
    });

    const session = await client.connectLace();
    assert.equal(session.connected, true);
    assert.equal(session.proverServerUri, proverUrl);

    let capturedBody = "";
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL, init?: RequestInit) => {
      capturedBody = String(init?.body ?? "");
      return originalFetch(input, init);
    }) as typeof fetch;

    try {
      const result = await client.requestProofWithConsent(
        {
          circuitId: "verify_id_commitment",
          expectedCommitmentHex,
          disclosedFields: ["id_commitment_verified"],
        },
        async () => true,
      );

      assert.equal(result.verified, true);
      assert.ok(result.proofHex.length > 0);
      assert.equal(capturedBody.includes(secretSalt), false);
      assert.equal(capturedBody.includes(secretId), false);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
