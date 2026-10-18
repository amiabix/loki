const { spawn } = require('node:child_process');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function run(threads, port) {
  const browser = spawn('chromium', [
    '--headless', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
    '--remote-allow-origins=*', `--remote-debugging-port=${port}`,
    `--user-data-dir=/tmp/loki-crypto-bench-${port}`,
    `http://127.0.0.1:8765/run-web.html?threads=${threads}`,
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  let browserErrors = '';
  browser.stderr.on('data', chunk => { browserErrors = (browserErrors + chunk).slice(-4000); });
  let socket;
  try {
    let target;
    for (let i = 0; i < 100; i++) {
      try {
        const tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
        target = tabs.find(tab => tab.url.includes('run-web.html'));
        if (target) break;
      } catch {}
      await sleep(100);
    }
    if (!target) throw new Error(`Chromium did not open the page: ${browserErrors}`);
    socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
    let id = 0;
    const evaluate = expression => new Promise((resolve, reject) => {
      const current = ++id;
      const receive = event => {
        const message = JSON.parse(event.data);
        if (message.id !== current) return;
        socket.removeEventListener('message', receive);
        if (message.error) reject(new Error(JSON.stringify(message.error)));
        else resolve(message.result.result.value);
      };
      socket.addEventListener('message', receive);
      socket.send(JSON.stringify({ id: current, method: 'Runtime.evaluate', params: { expression, returnByValue: true } }));
    });
    for (let i = 0; i < 180; i++) {
      const result = await evaluate('document.querySelector("#result")?.textContent');
      if (result && result !== 'running') {
        if (result.startsWith('ERROR:')) throw new Error(result);
        console.log(result);
        return;
      }
      await sleep(1000);
    }
    throw new Error(`browser proof timed out: ${browserErrors}`);
  } finally {
    socket?.close();
    browser.kill();
  }
}

(async () => { await run(0, 9222); await run(1, 9223); await run(4, 9224); })()
  .catch(error => { console.error(error); process.exitCode = 1; });
