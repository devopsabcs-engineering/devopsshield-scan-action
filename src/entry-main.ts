import * as core from '@actions/core';
import { defaultMainDeps, runAction } from './main';

void runAction(
  defaultMainDeps(core, async (markdown) => {
    await core.summary.addRaw(markdown).write();
  }),
);
