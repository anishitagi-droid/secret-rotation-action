// GitHub Actions executes a JS action by running `node <main>` directly against whatever's
// checked out — it does not run `npm install` first, so an unbundled dist/ that still
// `import`s from node_modules will fail with "Cannot find module" the moment anyone actually
// uses this as an action. This bundles the entrypoint and all of its dependencies into one
// self-contained file so the committed dist/index.js has no runtime dependency on
// node_modules being present at all.
import { build } from 'esbuild';

await build({
  entryPoints: ['src/index.ts'],
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'esm',
  outfile: 'dist/index.js',
  banner: {
    // esbuild's ESM output doesn't polyfill CommonJS-style `require`, but a couple of
    // dependencies still probe for it at load time; this keeps them from throwing.
    js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);",
  },
});
