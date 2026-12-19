// Guarded frontend child: stdout is a fixed protocol, never Vite diagnostics.
import { createServer } from '../frontend/node_modules/vite/dist/node/index.js';

let phase = 'config_loading';
let failed = false;
let server;
function refuse(category) {
  if (!failed) process.stdout.write(`REFUSED frontend_${category}\n`);
  failed = true;
}
const logger = {
  hasWarned: false, info() {}, warn() {}, warnOnce() {}, clearScreen() {},
  hasErrorLogged() { return failed; },
  error(message, options) {
    // Inspect internally only; never forward exception text, paths or payloads.
    const text = String(message ?? '') + String(options?.error?.message ?? '');
    if (/EACCES|EPERM|ENOSPC/.test(text) && /cache|deps_|\.vite/.test(text)) refuse('dependency_cache');
    else if (phase !== 'module_loading') refuse(phase);
    // Ordinary rejected proxy requests after listen are not process failures.
    // Module readiness is independently checked over HTTP by the parent.
  },
};
try {
  server = await createServer({
    configLoader: 'runner', mode: 'local-demo', cacheDir: process.argv[2],
    customLogger: logger,
    server: { host: '127.0.0.1', port: Number(process.argv[3]), strictPort: true },
  });
  phase = 'dependency_cache';
  await server.listen();
  phase = 'module_loading';
  if (!failed) process.stdout.write('FRONTEND_LISTENING\n');
  process.on('SIGTERM', async () => {
    await server.close();
    process.exit(0);
  });
} catch {
  refuse(phase);
  if (server) await server.close();
  process.exitCode = 2;
}
