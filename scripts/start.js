// One command: starts the server (logs stream to this terminal) and opens the client (UI) in the browser.
require('dotenv').config({ quiet: true });
const { spawn } = require('child_process');
const path = require('path');

const PORT = process.env.PORT || 3000;
const url = `http://localhost:${PORT}`;
const watch = process.argv.includes('--watch');

const server = spawn(process.execPath, [...(watch ? ['--watch'] : []), path.join(__dirname, '..', 'server.js')], {
  stdio: 'inherit', // server logs go straight to this terminal
});
server.on('exit', (code) => process.exit(code ?? 0));

const stop = () => server.kill();
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
process.on('exit', stop);

function openBrowser() {
  const cmd = process.platform === 'win32' ? ['cmd', ['/c', 'start', '""', url]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  spawn(cmd[0], cmd[1], { stdio: 'ignore', detached: true }).on('error', () => console.log(`Open ${url} in your browser`)).unref();
}

// wait until the server answers, then open the UI
(async function waitAndOpen(tries = 0) {
  try {
    const r = await fetch(`${url}/health`);
    if (r.ok) {
      console.log(`\n>>> Client + Server ready: ${url}  (Ctrl+C to stop)\n`);
      return process.argv.includes('--no-open') ? undefined : openBrowser();
    }
  } catch {}
  if (tries < 40) setTimeout(() => waitAndOpen(tries + 1), 250);
})();
