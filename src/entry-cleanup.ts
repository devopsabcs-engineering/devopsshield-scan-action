import * as core from '@actions/core';
import { defaultCleanupDeps, runCleanup } from './cleanup';

void runCleanup(defaultCleanupDeps(core));
