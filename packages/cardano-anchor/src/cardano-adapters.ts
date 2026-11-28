import type {
  BatchAnchorRecord,
  CardanoIndexerAdapter,
  IssuerKeyRecord,
  RevocationRecord,
} from "./cardano-anchor.js";

export interface MeshWalletSigner {
  getChangeAddress: () => Promise<string>;
  getUtxos: () => Promise<unknown[]>;
  signTx: (unsignedTx: string, partialSign?: boolean) => Promise<string>;
  submitTx: (signedTx: string) => Promise<string>;
}

export interface MeshTxBuilderLike {
  metadataValue: (
    label: number,
    value: Record<string, unknown>,
  ) => MeshTxBuilderLike;
  txOut: (
    address: string,
    assets: Array<{ unit: string; quantity: string }>,
  ) => MeshTxBuilderLike;
  changeAddress: (address: string) => MeshTxBuilderLike;
  selectUtxosFrom: (
    utxos: unknown[],
    strategy?: string,
    threshold?: string,
    includeCollateral?: boolean,
  ) => MeshTxBuilderLike;
  complete: () => Promise<string>;
}

export interface CardanoQueryBackend {
  getBatchAnchorById: (batchId: string) => Promise<BatchAnchorRecord | null>;
  getIssuerKeysByDid: (cardanoDid: string) => Promise<IssuerKeyRecord[]>;
  getRevocationByHash: (
    certHashHex: string,
  ) => Promise<RevocationRecord | null>;
  getConfirmationsForTx?: (txHash: string) => Promise<number>;
}

export function createMeshIndexerAdapter(params: {
  txBuilder: MeshTxBuilderLike;
  wallet: MeshWalletSigner;
  backend: CardanoQueryBackend;
  anchorAddress?: string;
}): CardanoIndexerAdapter {
  return {
    async queryBatchAnchor(batchId: string) {
      return params.backend.getBatchAnchorById(batchId);
    },
    async queryIssuerKeys(cardanoDid: string) {
      return params.backend.getIssuerKeysByDid(cardanoDid);
    },
    async queryRevocation(certHashHex: string) {
      return params.backend.getRevocationByHash(certHashHex);
    },
    async submitMetadataAnchor({ label, payload }) {
      const changeAddress = await params.wallet.getChangeAddress();
      const utxos = await params.wallet.getUtxos();
      const targetAddress = params.anchorAddress ?? changeAddress;

      const unsignedTx = await params.txBuilder
        .metadataValue(label, payload)
        .txOut(targetAddress, [{ unit: "lovelace", quantity: "2000000" }])
        .changeAddress(changeAddress)
        .selectUtxosFrom(utxos)
        .complete();

      const signedTx = await params.wallet.signTx(unsignedTx);
      const txHash = await params.wallet.submitTx(signedTx);
      const confirmations = params.backend.getConfirmationsForTx
        ? await params.backend.getConfirmationsForTx(txHash)
        : 1;

      return { txHash, confirmations };
    },
  };
}

export interface LucidTxBuilderLike {
  attachMetadata: (
    label: number,
    metadata: Record<string, unknown>,
  ) => LucidTxBuilderLike;
  payToAddress: (
    address: string,
    assets: { lovelace: bigint },
  ) => LucidTxBuilderLike;
  complete: () => Promise<{
    sign: () => {
      complete: () => Promise<{
        submit: () => Promise<string>;
      }>;
    };
  }>;
}

export interface LucidEvolutionLike {
  newTx: () => LucidTxBuilderLike;
  wallet: () => {
    address: () => Promise<string>;
  };
}

export function createLucidEvolutionAdapter(params: {
  lucid: LucidEvolutionLike;
  backend: CardanoQueryBackend;
  anchorAddress?: string;
}): CardanoIndexerAdapter {
  return {
    async queryBatchAnchor(batchId: string) {
      return params.backend.getBatchAnchorById(batchId);
    },
    async queryIssuerKeys(cardanoDid: string) {
      return params.backend.getIssuerKeysByDid(cardanoDid);
    },
    async queryRevocation(certHashHex: string) {
      return params.backend.getRevocationByHash(certHashHex);
    },
    async submitMetadataAnchor({ label, payload }) {
      const recipient =
        params.anchorAddress ?? (await params.lucid.wallet().address());

      const built = await params.lucid
        .newTx()
        .attachMetadata(label, payload)
        .payToAddress(recipient, { lovelace: 2_000_000n })
        .complete();

      const signed = await built.sign().complete();
      const txHash = await signed.submit();
      const confirmations = params.backend.getConfirmationsForTx
        ? await params.backend.getConfirmationsForTx(txHash)
        : 1;

      return { txHash, confirmations };
    },
  };
}
