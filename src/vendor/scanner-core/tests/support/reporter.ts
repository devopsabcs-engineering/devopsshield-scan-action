import * as fs from 'node:fs';
import * as path from 'node:path';
import Mocha from 'mocha';

type JUnitConstructor = new (runner: Mocha.Runner, options?: { reporterOptions?: Record<string, string> }) => unknown;

/**
 * mocha-junit-reporter 2.2.1 calls `Base.call(this)`, which mocha 12's class-based Base rejects.
 * Load it against a callable Base that delegates to the real one, then restore mocha's export.
 */
function loadJUnitReporter(): JUnitConstructor {
  const reporters = Mocha.reporters as unknown as { Base: typeof Mocha.reporters.Base };
  const OriginalBase = reporters.Base;
  function CallableBase(this: object, runner: Mocha.Runner, options?: Mocha.MochaOptions): void {
    Object.assign(this, Reflect.construct(OriginalBase, [runner, options]) as object);
  }
  Object.setPrototypeOf(CallableBase, OriginalBase);
  CallableBase.prototype = Object.create(OriginalBase.prototype) as object;
  reporters.Base = CallableBase as unknown as typeof Mocha.reporters.Base;
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require('mocha-junit-reporter') as JUnitConstructor;
  } finally {
    reporters.Base = OriginalBase;
  }
}

const osName: Record<string, string> = { win32: 'windows', linux: 'linux', darwin: 'macos' };

/** Spec output on the console plus JUnit XML in test-results/junit-<os>.xml. */
class SpecAndJUnitReporter extends Mocha.reporters.Spec {
  constructor(runner: Mocha.Runner, options?: Mocha.MochaOptions) {
    super(runner, options);
    const mochaFile = path.resolve('test-results', `junit-${osName[process.platform] ?? process.platform}.xml`);
    fs.mkdirSync(path.dirname(mochaFile), { recursive: true });
    const JUnitReporter = loadJUnitReporter();
    new JUnitReporter(runner, { reporterOptions: { mochaFile, testsuitesTitle: `DevOpsShield scanner-core (${process.platform})` } });
  }
}

export = SpecAndJUnitReporter;
