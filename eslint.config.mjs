// The rules `npm run lint:src` holds src/ to: no code is run from a string.
// Type errors are the compiler's, in `npm run lint`.
import parser from '@typescript-eslint/parser'

export default [
  {
    files: ['src/**/*.{ts,mts,cts}'],
    languageOptions: {
      parser,
      // The rules below read a name as the runtime's own only when it is
      // declared here, and a file can declare one of its own over it.
      globals: {
        global: 'readonly',
        setInterval: 'readonly',
        setTimeout: 'readonly',
      },
    },
    rules: {
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
    },
  },
]
