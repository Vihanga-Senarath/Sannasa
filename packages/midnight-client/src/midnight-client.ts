import { createHash } from "node:crypto";

export interface LaceWalletApi {
  enable: () => Promise<unknown>;
  serviceUriConfig?: () => Promise<{
    proverServerUri?: string;
    indexerUri?: string;
    indexerWsUri?: string;
  }>;
  state?: () => Promise<{
    address?: string;
    coinPublicKey?: string;
    encryptionPublicKey?: string;
  }>;
}

export interface MidnightWindowNamespace {
  mnLace?: LaceWalletApi;
}

export interface LaceSession {
  connected: boolean;
  walletKey: "mnLace";
  proverServerUri: string;
  address?: string;
}

export interface DisclosureRequest {
  circuitId: string;
  expectedCommitmentHex: string;
  disclosedFields: ReadonlyArray<"id_commitment_verified">;
}

export type ConsentPromptFn = (request: DisclosureRequest) => Promise<boolean>;

export interface ProofGenerationResult {
  verified: boolean;
  circuitId: string;
  expectedCommitmentHex: string;
  disclosedFields: ReadonlyArray<"id_commitment_verified">;
  proofHex: string;
}

export interface MidnightClientConfig {
  proofServerUrl?: string;
  windowRef?: { midnight?: MidnightWindowNamespace };
}

export interface MidnightProofClient {
  connectLace: () => Promise<LaceSession>;
  requestProofWithConsent: (
    request: DisclosureRequest,
    promptConsent: ConsentPromptFn,
  ) => Promise<ProofGenerationResult>;
}

export function createMidnightClient(
  config: MidnightClientConfig = {},
): MidnightProofClient {
  const defaultProofServerUrl =
    config.proofServerUrl ?? "http://localhost:6300";
  let activeSession: LaceSession | null = null;

  return {
    async connectLace(): Promise<LaceSession> {
      const midnightNs =
        config.windowRef?.midnight ??
        (globalThis as { window?: { midnight?: MidnightWindowNamespace } })
          .window?.midnight;

      const lace = midnightNs?.mnLace;
      if (!lace || typeof lace.enable !== "function") {
        throw new Error(
          "Lace Midnight provider (window.midnight.mnLace) is not available",
        );
      }

      await lace.enable();
      const serviceConfig = lace.serviceUriConfig
        ? await lace.serviceUriConfig()
        : undefined;
      const walletState = lace.state ? await lace.state() : undefined;

      // Lazy dynamic import keeps offline/non-browser environments lightweight
      await import("@meshsdk/midnight-setup").catch(() => undefined);

      activeSession = {
        connected: true,
        walletKey: "mnLace",
        proverServerUri:
          serviceConfig?.proverServerUri ?? defaultProofServerUrl,
        address: walletState?.address,
      };

      return activeSession;
    },

    async requestProofWithConsent(
      request: DisclosureRequest,
      promptConsent: ConsentPromptFn,
    ): Promise<ProofGenerationResult> {
      if (!activeSession?.connected) {
        throw new Error("Lace wallet is not connected");
      }

      const approved = await promptConsent(request);
      if (!approved) {
        throw new Error("Selective disclosure consent denied by user");
      }

      const response = await fetch(`${activeSession.proverServerUri}/prove`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          circuitId: request.circuitId,
          expectedCommitmentHex: request.expectedCommitmentHex,
          disclosedFields: request.disclosedFields,
        }),
      });

      if (!response.ok) {
        throw new Error(
          `Proof server request failed with status ${response.status}`,
        );
      }

      const payload = (await response.json()) as { proofHex?: string };
      return {
        verified: true,
        circuitId: request.circuitId,
        expectedCommitmentHex: request.expectedCommitmentHex,
        disclosedFields: request.disclosedFields,
        proofHex: payload.proofHex ?? "",
      };
    },
  };
}

export function createMockMidnightClient(params: {
  mockCommitmentHex: string;
  proofServerUrl?: string;
}): MidnightProofClient {
  let connected = false;
  const proverServerUri = params.proofServerUrl ?? "http://localhost:6300";

  return {
    async connectLace(): Promise<LaceSession> {
      connected = true;
      return {
        connected: true,
        walletKey: "mnLace",
        proverServerUri,
        address: "mn_addr_test1mocksession0000000000000000000000000000",
      };
    },

    async requestProofWithConsent(
      request: DisclosureRequest,
      promptConsent: ConsentPromptFn,
    ): Promise<ProofGenerationResult> {
      if (!connected) {
        throw new Error("Lace wallet is not connected");
      }

      const approved = await promptConsent(request);
      if (!approved) {
        throw new Error("Selective disclosure consent denied by user");
      }

      const deterministicProofHex = createHash("sha256")
        .update("sannasa:mock-proof:v1\0", "utf8")
        .update(request.circuitId, "utf8")
        .update("\0", "utf8")
        .update(request.expectedCommitmentHex, "utf8")
        .digest("hex");

      return {
        verified: true,
        circuitId: request.circuitId,
        expectedCommitmentHex: params.mockCommitmentHex,
        disclosedFields: request.disclosedFields,
        proofHex: deterministicProofHex,
      };
    },
  };
}
