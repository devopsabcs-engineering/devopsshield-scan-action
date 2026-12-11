import assert from 'node:assert/strict';
import { TaskError } from '../../src/errors';
import { type ImagePins, isPinnedReference, resolveImage, scannerPlatform } from '../../src/image';
import { LINUX_IMAGE, WINDOWS_IMAGE } from '../support/fakes';

const PINS: ImagePins = { version: '6.0.1', releaseId: 1, sourceSha: 'c'.repeat(40), linux: LINUX_IMAGE, windows: WINDOWS_IMAGE };
const NULL_PINS: ImagePins = { version: null, releaseId: null, sourceSha: null, linux: null, windows: null };

function throwsKey(action: () => unknown, key: string): void {
  assert.throws(action, (error: unknown) => error instanceof TaskError && error.key === key);
}

describe('image policy', () => {
  it('maps Node platforms to scanner platforms', () => {
    assert.equal(scannerPlatform('linux'), 'linux');
    assert.equal(scannerPlatform('win32'), 'windows');
    throwsKey(() => scannerPlatform('darwin'), 'PlatformUnsupported');
  });

  it('defaults to the injected pin per platform', () => {
    assert.equal(resolveImage('linux', undefined, PINS), LINUX_IMAGE);
    assert.equal(resolveImage('windows', '', PINS), WINDOWS_IMAGE);
    assert.equal(resolveImage('linux', '   ', PINS), LINUX_IMAGE);
  });

  it('fails fast when the injected pins are null', () => {
    throwsKey(() => resolveImage('linux', undefined, NULL_PINS), 'ImagePinUnavailable');
    throwsKey(() => resolveImage('windows', undefined, NULL_PINS), 'ImagePinUnavailable');
  });

  it('rejects pins that are not digest references', () => {
    throwsKey(() => resolveImage('linux', undefined, { ...PINS, linux: 'devopsshield/devopsshield:latest' }), 'ImagePinUnavailable');
  });

  it('accepts a digest-pinned devopsshield override', () => {
    const override = `docker.io/devopsshield/devopsshield@sha256:${'0123456789abcdef'.repeat(4)}`;
    assert.equal(resolveImage('linux', `  ${override} `, NULL_PINS), override);
  });

  const badOverrides = [
    'devopsshield/devopsshield:latest',
    'docker.io/devopsshield/devopsshield:latest',
    'docker.io/devopsshield/devopsshield:6.0.1',
    'devopsshield/devopsshield',
    `ghcr.io/devopsshield/devopsshield@sha256:${'a'.repeat(64)}`,
    `docker.io/evil/devopsshield@sha256:${'a'.repeat(64)}`,
    `docker.io/devopsshield/devopsshield@sha256:${'A'.repeat(64)}`,
    `docker.io/devopsshield/devopsshield@sha256:${'a'.repeat(63)}`,
    `docker.io/devopsshield/devopsshield:latest@sha256:${'a'.repeat(64)}`,
    `docker.io/devopsshield/devopsshield@sha512:${'a'.repeat(64)}`,
  ];
  for (const override of badOverrides) {
    it(`rejects override ${override}`, () => {
      assert.equal(isPinnedReference(override), false);
      throwsKey(() => resolveImage('linux', override, PINS), 'ImageOverrideInvalid');
    });
  }
});
