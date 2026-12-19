import { spawn as nodeSpawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// Distribution lists and mail-enabled security groups can only be made by Exchange Online: Microsoft Graph cannot create
// them. r360's image carries PowerShell 7 and the ExchangeOnlineManagement module (see Dockerfile), and this runs
// server/exo/New-R360ExoGroup.ps1 with the APPROVER's delegated Exchange.Manage token.
//   - The spec goes in on stdin as JSON, already validated; the script splats it into New-DistributionGroup.
//   - The token goes in one environment variable that the script removes at once; it is never on the command line,
//     never logged, and the child gets no other secret (a minimal environment).
export const EXO_SCRIPT = fileURLToPath(new URL('./exo/New-R360ExoGroup.ps1', import.meta.url));
export const EXO_TIMEOUT_MS = 180000;

export function createExchangeRunner({ pwsh = process.env.R360_PWSH || 'pwsh', script = EXO_SCRIPT, spawn = nodeSpawn, timeoutMs = EXO_TIMEOUT_MS, env = process.env } = {}) {
  return {
    create(token, spec, upn) {
      return new Promise((resolve, reject) => {
        const fail = msg => reject(Object.assign(new Error(msg), { status: 502 }));
        let child;
        try {
          child = spawn(pwsh, ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', script], {
            env: { PATH: env.PATH || '', HOME: env.HOME || '/tmp', PSModulePath: env.PSModulePath || '', R360_EXO_TOKEN: token, R360_EXO_UPN: upn },
            stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
          });
        } catch (e) { return fail(`PowerShell could not start: ${e.message}`); }
        let out = '';
        let err = '';
        const timer = setTimeout(() => { child.kill('SIGKILL'); fail(`Exchange Online did not finish within ${timeoutMs / 1000} seconds. Check Exchange for the group before asking again.`); }, timeoutMs);
        child.stdout.on('data', d => { out += d; if (out.length > 200000) out = out.slice(-100000); });
        child.stderr.on('data', d => { err += d; if (err.length > 20000) err = err.slice(-10000); });
        child.on('error', e => { clearTimeout(timer); fail(e.code === 'ENOENT' ? 'r360\'s image has no PowerShell 7, so it cannot reach Exchange Online. Rebuild it: cd C:\\path\\to\\remediation-360; .\\tools\\Install-R360Local.ps1 -Update -Apply' : `PowerShell failed to start: ${e.message}`); });
        child.on('close', () => {
          clearTimeout(timer);
          const line = out.trim().split(/\r?\n/).reverse().find(l => l.trim().startsWith('{'));
          let r = null;
          try { r = line ? JSON.parse(line) : null; } catch { r = null; }
          if (r?.ok && /^[0-9a-f-]{36}$/i.test(r.id || '')) return resolve({ id: r.id.toLowerCase(), mail: String(r.mail || '') });
          const why = String(r?.error || err.trim().split(/\r?\n/).pop() || 'no answer').replace(/eyJ[\w-]+\.[\w-]+\.[\w-]*/g, '[token]').slice(0, 400);
          fail(`Exchange Online refused: ${why}${/denied|permission|not allowed|RBAC/i.test(why) ? ' The approver needs Exchange Recipient Administrator active (PIM).' : ''}`);
        });
        child.stdin.end(JSON.stringify(spec));
      });
    },
  };
}
