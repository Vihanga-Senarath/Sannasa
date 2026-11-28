declare module "@meshsdk/midnight-setup" {
  export interface MidnightSetupConfig {
    proofServerUri?: string;
    indexerUri?: string;
    indexerWsUri?: string;
  }

  export function setupMidnightProviders(
    config?: MidnightSetupConfig,
  ): Promise<Record<string, unknown>> | Record<string, unknown>;
}
