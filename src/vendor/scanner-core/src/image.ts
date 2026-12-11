import { TaskError } from './errors';

export type ScannerPlatform = 'linux' | 'windows';

/** Pins are packaging data owned by each provider; this module only validates them. */
export interface ImagePins {
  version: string | null;
  releaseId: string | number | null;
  sourceSha: string | null;
  linux: string | null;
  windows: string | null;
}

const DIGEST_REFERENCE = /^docker\.io\/devopsshield\/devopsshield@sha256:[0-9a-f]{64}$/;

export function isPinnedReference(reference: string): boolean {
  return DIGEST_REFERENCE.test(reference);
}

export function scannerPlatform(nodePlatform: NodeJS.Platform): ScannerPlatform {
  if (nodePlatform === 'linux') {
    return 'linux';
  }
  if (nodePlatform === 'win32') {
    return 'windows';
  }
  throw new TaskError('PlatformUnsupported', [nodePlatform]);
}

/**
 * Returns a digest-pinned image reference. Tags, `latest` and other registries are never
 * returned; an override must itself be a pinned devopsshield digest (signature checks are the
 * test harness's job).
 */
export function resolveImage(platform: ScannerPlatform, override: string | undefined, pins: ImagePins): string {
  const requested = override?.trim() ?? '';
  if (requested !== '') {
    if (!isPinnedReference(requested)) {
      throw new TaskError('ImageOverrideInvalid');
    }
    return requested;
  }

  const pinned = pins[platform];
  if (typeof pinned !== 'string' || !isPinnedReference(pinned)) {
    throw new TaskError('ImagePinUnavailable', [platform]);
  }
  return pinned;
}
