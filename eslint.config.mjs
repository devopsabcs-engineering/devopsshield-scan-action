import { defineConfig } from 'eslint/config';
import tseslint from 'typescript-eslint';

export default defineConfig(
  {
    // The vendored copy is linted upstream; local edits are rejected by the lock test.
    ignores: ['dist/**', 'test-dist/**', 'coverage/**', 'test-results/**', 'node_modules/**', 'src/vendor/**', '**/*.mjs'],
  },
  {
    files: ['**/*.ts'],
    extends: [tseslint.configs.recommendedTypeChecked],
    languageOptions: {
      parserOptions: {
        project: ['./tsconfig.json', './tsconfig.test.json'],
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
);
