// Builds the web pages into web/dist. Works the same on Windows, macOS and Linux.
import * as esbuild from 'esbuild';
await esbuild.build({ entryPoints: ['web/src/main.jsx'], bundle: true, minify: true, outfile: 'web/dist/app.js', jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' }, logLevel: 'info' });
