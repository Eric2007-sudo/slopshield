#!/usr/bin/env node
/**
 * Cross-platform Luxor Agent Cloud (@luxorai/sandbox) runner for SlopShield.
 *
 * Modes:
 *   --mode ping                                 -> verify Luxor microVM connectivity
 *   --mode repo --target <github_git_url>       -> isolated git clone --depth 1 + full AST / .env / .js.map scan
 *   --mode url  --target <public_https_url>     -> isolated SPA headless browser / dynamic JS & network probe
 *
 * Reads LUXOR_API_KEY from environment (lx_... or tk_...).
 * Outputs a single JSON object to stdout for Python orchestration.
 */

import process from "node:process";

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const key = argv[i].slice(2);
      const val = argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[++i] : "true";
      args[key] = val;
    }
  }
  return args;
}

function buildRepoInnerScript(repoUrl) {
  // Single-quoted python audit script executed safely inside the disposable Luxor Linux microVM
  const pyAudit = [
    "import ast, json, pathlib, re, sys",
    "root = pathlib.Path('/tmp/target')",
    "dotfiles, sourcemaps, ast_issues, risky_scripts = [], [], [], []",
    "SKIP = {'.git', 'node_modules', 'dist', 'build', '.next', '__pycache__', 'venv', '.venv'}",
    "for p in root.rglob('*'):",
    "  if any(part in SKIP for part in p.parts) or not p.is_file(): continue",
    "  rel = str(p.relative_to(root))",
    "  name = p.name.lower()",
    "  if re.match(r'^\\.env(?:\\.local|\\.production|\\.prod|\\.development)?$', name) and not name.endswith(('.example','.sample','.template')):",
    "    dotfiles.append(rel)",
    "  elif name.endswith('.js.map'):",
    "    sourcemaps.append(rel)",
    "  elif name == 'package.json' and p.stat().st_size < 200_000:",
    "    try:",
    "      data = json.loads(p.read_text(errors='ignore'))",
    "      for hook in ('preinstall','install','postinstall'):",
    "        cmd = str((data.get('scripts') or {}).get(hook, ''))",
    "        if re.search(r'(curl\\s+.*\\|\\s*(ba)?sh|wget\\s+.*\\|\\s*(ba)?sh|base64\\s+-d|eval\\s*\\()', cmd, re.I):",
    "          risky_scripts.append({'file': rel, 'hook': hook, 'cmd': cmd[:120]})",
    "    except Exception: pass",
    "  elif name.endswith('.py') and p.stat().st_size < 150_000 and len(ast_issues) < 25:",
    "    try:",
    "      tree = ast.parse(p.read_text(errors='ignore'))",
    "      for node in ast.walk(tree):",
    "        if isinstance(node, ast.Call):",
    "          fn = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else '')",
    "          if fn in ('eval','exec'):",
    "            ast_issues.append({'file': rel, 'line': node.lineno, 'kind': 'eval_exec', 'detail': f'{fn}() call'})",
    "          elif fn in ('run','Popen','call','check_output') and any(k.arg=='shell' and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):",
    "            ast_issues.append({'file': rel, 'line': node.lineno, 'kind': 'shell_true', 'detail': f'{fn}(..., shell=True)'})",
    "          elif fn == 'execute' and node.args and isinstance(node.args[0], ast.JoinedStr):",
    "            s = ''.join(c.value for c in node.args[0].values if isinstance(c, ast.Constant) and isinstance(c.value, str)).upper()",
    "            if any(kw in s for kw in ('SELECT ','INSERT ','UPDATE ','DELETE ','WHERE ')):",
    "              ast_issues.append({'file': rel, 'line': node.lineno, 'kind': 'sqli_fstring', 'detail': 'execute(f\"...SQL...\")'})",
    "    except Exception: pass",
    "print(json.dumps({'ok': True, 'dotfiles': dotfiles[:15], 'sourcemaps': sourcemaps[:15], 'risky_scripts': risky_scripts[:10], 'ast_issues': ast_issues[:25]}))",
  ].join("\n");

  const b64Py = Buffer.from(pyAudit, "utf8").toString("base64");
  const safeUrl = repoUrl.replace(/'/g, "'\\''");
  return `rm -rf /tmp/target && git clone --depth 1 --quiet '${safeUrl}' /tmp/target && echo '${b64Py}' | base64 -d | python3 -`;
}

function buildUrlSpaInnerScript(targetUrl) {
  // Runs Playwright headless Chromium if available inside the Luxor microVM;
  // otherwise falls back cleanly to a sandboxed Node fetch + dynamic script/sourcemap inspector.
  const spaScript = `
const target = ${JSON.stringify(targetUrl)};
const out = { ok: true, browser_used: false, final_url: target, scripts: [], sourcemaps: [], api_endpoints: [], console_errors: [], next_data_exposed: false };

async function runPlaywright() {
  let pw;
  try { pw = await import('playwright'); } catch { return false; }
  const browser = await pw.chromium.launch({ headless: true, args: ['--no-sandbox'] });
  try {
    const page = await browser.newPage({ userAgent: 'SlopShield-LuxorSandbox/2.0 (Read-Only Audit)' });
    const reqScripts = new Set();
    const apiUrls = new Set();
    page.on('request', req => {
      const u = req.url();
      const rt = req.resourceType();
      if (rt === 'script') reqScripts.add(u);
      if (rt === 'fetch' || rt === 'xhr') apiUrls.add(u);
    });
    page.on('console', msg => {
      if (msg.type() === 'error' && out.console_errors.length < 10) {
        out.console_errors.push(msg.text().slice(0, 180));
      }
    });
    await page.goto(target, { waitUntil: 'networkidle', timeout: 8000 }).catch(() => {});
    out.browser_used = true;
    out.final_url = page.url();
    out.scripts = [...reqScripts].slice(0, 20);
    out.api_endpoints = [...apiUrls].slice(0, 20);
    out.next_data_exposed = await page.evaluate(() => Boolean(window.__NEXT_DATA__)).catch(() => false);
    for (const sUrl of out.scripts.slice(0, 8)) {
      const clean = sUrl.split('?')[0];
      if (!clean.endsWith('.js')) continue;
      try {
        const r = await fetch(clean + '.map', { signal: AbortSignal.timeout(2500) });
        if (r.ok && !(r.headers.get('content-type') || '').includes('text/html')) {
          const txt = (await r.text()).slice(0, 2000);
          if (txt.includes('"mappings"') && txt.includes('"sources"')) out.sourcemaps.push(clean + '.map');
        }
      } catch {}
    }
    return true;
  } finally {
    await browser.close();
  }
}

async function runFallbackFetch() {
  const r = await fetch(target, { signal: AbortSignal.timeout(5000), headers: { 'User-Agent': 'SlopShield-LuxorSandbox/2.0' } });
  out.final_url = r.url;
  const html = await r.text();
  out.next_data_exposed = html.includes('__NEXT_DATA__');
  const matches = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)];
  const origin = new URL(r.url).origin;
  for (const m of matches.slice(0, 12)) {
    try {
      const full = new URL(m[1], r.url).href;
      if (new URL(full).origin === origin) out.scripts.push(full);
    } catch {}
  }
  for (const sUrl of out.scripts.slice(0, 6)) {
    const clean = sUrl.split('?')[0];
    if (!clean.endsWith('.js')) continue;
    try {
      const mr = await fetch(clean + '.map', { signal: AbortSignal.timeout(2500) });
      if (mr.ok && !(mr.headers.get('content-type') || '').includes('text/html')) {
        const txt = (await mr.text()).slice(0, 2000);
        if (txt.includes('"mappings"') && txt.includes('"sources"')) out.sourcemaps.push(clean + '.map');
      }
    } catch {}
  }
}

(async () => {
  const usedPw = await runPlaywright().catch(() => false);
  if (!usedPw) await runFallbackFetch();
  console.log(JSON.stringify(out));
})().catch(err => {
  console.log(JSON.stringify({ ok: false, error: String(err) }));
});
`;
  const b64Js = Buffer.from(spaScript, "utf8").toString("base64");
  return `echo '${b64Js}' | base64 -d > /tmp/spa_audit.mjs && node /tmp/spa_audit.mjs`;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const mode = args.mode || "ping";
  const target = args.target || "";

  if (!process.env.LUXOR_API_KEY) {
    console.log(JSON.stringify({ ok: false, error: "LUXOR_API_KEY not set" }));
    process.exit(2);
  }

  let LuxorSandbox, stdoutText;
  try {
    const mod = await import("@luxorai/sandbox");
    LuxorSandbox = mod.LuxorSandbox;
    stdoutText = mod.stdoutText;
  } catch (err) {
    console.log(JSON.stringify({ ok: false, error: "Package @luxorai/sandbox not installed. Run `npm install`." }));
    process.exit(3);
  }

  const sandbox = new LuxorSandbox();
  const t0 = Date.now();
  const session = await sandbox.createAndWait({ name: `slopshield-${mode}-${Date.now().toString(36)}` });
  try {
    let cmd;
    if (mode === "ping") {
      cmd = `python3 -c "import json, platform; print(json.dumps({'ok': True, 'uname': platform.platform()}))"`;
    } else if (mode === "repo") {
      cmd = buildRepoInnerScript(target);
    } else if (mode === "url") {
      cmd = buildUrlSpaInnerScript(target);
    } else {
      throw new Error(`Unsupported mode: ${mode}`);
    }

    const res = await session.exec("bash", { args: ["-lc", cmd] });
    const rawOut = (stdoutText ? stdoutText(res) : (res.stdout || "")).trim();
    const lastLine = rawOut.split(/\r?\n/).filter(Boolean).pop() || "{}";
    let parsed;
    try {
      parsed = JSON.parse(lastLine);
    } catch {
      parsed = { ok: res.exitCode === 0, raw: rawOut.slice(0, 1000) };
    }
    console.log(
      JSON.stringify({
        ok: res.exitCode === 0 && parsed.ok !== false,
        exitCode: res.exitCode,
        duration_ms: Date.now() - t0,
        sandbox_id: session.id || session.name || "luxor-microvm",
        data: parsed,
      })
    );
  } finally {
    if (typeof session.close === "function") {
      await session.close().catch(() => {});
    } else if (typeof session.destroy === "function") {
      await session.destroy().catch(() => {});
    }
  }
}

main().catch((err) => {
  console.log(JSON.stringify({ ok: false, error: String(err) }));
  process.exit(1);
});
