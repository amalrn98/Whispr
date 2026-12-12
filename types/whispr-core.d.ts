export type KdfTier = 0 | 1 | 2;

export interface EcPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

export interface IdentityKeyPair {
  algorithm: 'ECDSA-P256';
  createdAt: string;
  fingerprint: string;
  publicJwk: EcPublicJwk;
  privateJwk: JsonWebKey;
}

export interface AttachmentPayload {
  name: string;
  type: string;
  data: Uint8Array;
}

export interface SecurityPolicy {
  requirePassword?: boolean;
  minPasswordLength?: number;
  enforceExpiration?: boolean;
}

export interface EncodeOptions {
  formatVersion?: 2 | 3;
  scattered?: boolean;
  compress?: boolean;
  kdfTier?: KdfTier;
  signingKey?: Pick<IdentityKeyPair, 'publicJwk' | 'privateJwk'> | null;
  attachment?: AttachmentPayload | null;
  expiresAt?: number | null;
  policy?: SecurityPolicy | null;
}

export interface EncodeStats {
  version: 2 | 3;
  payloadBytes: number;
  totalBytesEmbedded: number;
  capacityBytes: number;
  compressed: boolean;
  scattered: boolean;
  signed: boolean;
  kdfTier: KdfTier;
  kdfIterations: number;
  modifiedBits: number;
  totalRgbBits: number;
  modifiedRatio: number;
}

export interface DecodeOptions {
  policy?: SecurityPolicy | null;
  expectedSignerJwk?: EcPublicJwk | null;
  trustedFingerprints?: string[];
}

export interface DecodeMetadata {
  version: 1 | 2 | 3;
  passwordProtected: boolean;
  aadAuthenticated: boolean;
  scattered: boolean;
  compressed: boolean;
  kdfTier?: KdfTier;
  kdfIterations: number;
  signed: boolean;
  signatureValid: boolean | null;
  signerFingerprint: string | null;
  signerPublicJwk?: EcPublicJwk | null;
  signerTrusted: boolean | null;
  expiresAt: number | null;
  expired: boolean;
  attachment: AttachmentPayload | null;
}

export interface DecodeResult {
  message: string;
  metadata: DecodeMetadata;
}

export interface PayloadInspection {
  found: boolean;
  version?: 1 | 2 | 3;
  payloadBytes?: number;
  passwordRequired?: boolean | null;
  scattered?: boolean;
  compressed?: boolean;
  signed?: boolean;
  envelope?: boolean;
  kdfTier?: KdfTier | null;
  kdfIterations?: number;
}

export interface ImageHeaderInspection {
  type: 'image/png' | 'image/jpeg';
  width: number | null;
  height: number | null;
}

export class WhisprError extends Error {
  readonly code:
    | 'NO_CRYPTO'
    | 'INVALID_INPUT'
    | 'INVALID_IMAGE'
    | 'FILE_TOO_LARGE'
    | 'IMAGE_TOO_LARGE'
    | 'CAPACITY_EXCEEDED'
    | 'NO_MESSAGE'
    | 'PASSWORD_REQUIRED'
    | 'DECRYPT_FAILED'
    | 'POLICY_VIOLATION'
    | 'MESSAGE_EXPIRED'
    | 'UNSUPPORTED_FEATURE';
  constructor(code: WhisprError['code'], message: string);
}

export const FORMAT_VERSION: 3;
export const PBKDF2_ITERATIONS: 600000;
export const KDF_TIERS: Readonly<Record<KdfTier, number>>;
export const LIMITS: Readonly<{
  maxPngBytes: number;
  maxJpegBytes: number;
  maxPixels: number;
  maxDimension: number;
}>;

export function capacityBytes(width: number, height: number): number;
export function requiredBytes(message: string, options?: EncodeOptions): number;
export function inspectImageHeader(
  bytes: Uint8Array | ArrayBuffer,
  options?: {
    fileSize?: number;
    maxPngBytes?: number;
    maxJpegBytes?: number;
    maxPixels?: number;
    maxDimension?: number;
  }
): ImageHeaderInspection;
export function inspectPayload(pixels: Uint8ClampedArray | Uint8Array): PayloadInspection;
export function generateIdentityKeyPair(): Promise<IdentityKeyPair>;
export function publicKeyFingerprint(publicJwk: EcPublicJwk): Promise<string>;
export function encode(
  pixels: Uint8ClampedArray | Uint8Array,
  message: string,
  password?: string,
  options?: EncodeOptions
): Promise<EncodeStats>;
export function decode(
  pixels: Uint8ClampedArray | Uint8Array,
  password?: string,
  options?: DecodeOptions
): Promise<string>;
export function decodeDetailed(
  pixels: Uint8ClampedArray | Uint8Array,
  password?: string,
  options?: DecodeOptions
): Promise<DecodeResult>;
