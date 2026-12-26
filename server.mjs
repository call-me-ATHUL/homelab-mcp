#!/usr/bin/env node
// homelab-forensics MCP server — stdio JSON-RPC, zero dependencies.
// Scope: local inventory + credential hygiene + public GitHub lookups.
// It never prints the contents of credential-class files.

import { promises as fs } from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';

const SERVER = { name: 'homelab-forensics', version: '0.1.0' };
const PROTOCOL = '2025-06-18';
const SAFE_ROOTS = ['/home/athul'];
const FORBIDDEN = ['/proc', '/sys', '/dev', '/run', '/root', '/etc/shadow'];

const CRED_RE =
  /(backup[-_. ]?codes?|recovery[-_. ]?codes?|\.env(\b|$)|auth[-_]?key|\.credentials|credential|password|passwd|secret|token|\.pem$|\.key$|id_(ed25519|rsa|ecdsa|dsa)|\.p12$|\.pfx$|\.kdbx$|\.netrc$|git-credentials|\.ovpn$|\.pcapng?$)/i;

const ARCHIVE_RE = /\.(zip|tar|tgz|tbz2?|txz|gz|xz|bz2|7z|rar|zst|bak|bak\..+|bkp|old|orig|bundle|img|bin)$/i;

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.cache', '.npm', '.cargo', '.rustup', '.local/share',
  '.mozilla', '.config/google-chrome', '.config/chromium', '.config/BraveSoftware',
  'proc', 'sys', 'dev',
]);

function fail(message) {
  const e = new Error(message);
  e.isToolError = true;
  return e;
}

function resolveRoot(p) {
  const abs = path.resolve(p ?? '/home/athul');
  for (const bad of FORBIDDEN) {
    if (abs === bad || abs.startsWith(bad + '/')) throw fail(`refused: ${bad} is out of scope`);
  }
  const ok = SAFE_ROOTS.some((r) => abs === r || abs.startsWith(r + '/'));
  if (!ok) throw fail(`refused: path must stay under ${SAFE_ROOTS.join(', ')}`);
  return abs;
}

async function walk(root, { maxDepth = 4, maxEntries = 150000, fileFilter = null } = {}) {
  const out = [];
  let seen = 0;
  const stack = [{ dir: root, depth: 0 }];
  while (stack.length && out.length < maxEntries && seen < maxEntries * 4) {
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (depth < maxDepth && !SKIP_DIRS.has(ent.name)) stack.push({ dir: full, depth: depth + 1 });
      } else if (ent.isFile()) {
        seen += 1;
        if (fileFilter && !fileFilter(ent.name)) continue;
        out.push(full);
        if (out.length >= maxEntries) break;
      }
    }
  }
  return out;
}

// Directory-only traversal: cheap way to locate git checkouts without stat-ing every file.
async function findGitRepos(root, maxDepth = 4) {
  const repos = [];
  const stack = [{ dir: root, depth: 0 }];
  while (stack.length) {
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    if (entries.some((e) => e.isDirectory() && e.name === '.git')) {
      repos.push(dir);
      continue; // do not descend into the checkout's own subdirectories
    }
    if (depth >= maxDepth) continue;
    for (const ent of entries) {
      if (ent.isDirectory() && !SKIP_DIRS.has(ent.name)) stack.push({ dir: path.join(dir, ent.name), depth: depth + 1 });
    }
  }
  return repos;
}

const CODE_EXT = new Set([
  '.go', '.s', '.c', '.h', '.cc', '.cpp', '.rs', '.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.rb', '.php', '.java', '.kt', '.swift', '.sh', '.bash', '.zsh', '.fish', '.md', '.html', '.css',
  '.scss', '.vue', '.lua', '.toml', '.ini',
]);

// Classify by file name only. Source files that merely mention secrets (e.g. Go's
// runtime/secret.go) are not credential material and must not be flagged.
function classify(name) {
  const ext = path.extname(name).toLowerCase();
  const base = path.basename(name).toLowerCase();
  if (/backup[-_. ]?codes?|recovery[-_. ]?codes?/.test(base)) return 'mfa-backup-codes';
  if (/\.(example|sample|template|dist)$/i.test(base)) return 'other';
  if (CODE_EXT.has(ext)) return ARCHIVE_RE.test(name) ? 'archive' : 'other';
  if (base === '.bash_history' || base === '.zsh_history' || base === '.python_history') return 'secret-material';
  if (/\.pem$/.test(base) && /(^|[-_.])pub(lic)?([-_.]|$)/.test(base)) return 'other';
  if (/^id_(ed25519|rsa|ecdsa|dsa)/.test(base) || ['.pem', '.key', '.p12', '.pfx', '.kdbx', '.jks', '.keystore', '.ovpn'].includes(ext))
    return 'private-key';
  if (base === '.netrc' || base === '.git-credentials' || base === 'authkey' || /(^|\.)env(\.|$)/.test(base))
    return 'secret-material';
  if (/\.(txt|json|ya?ml|conf|cfg|log)$/.test(base) && CRED_RE.test(base)) return 'credential-like';
  if (ARCHIVE_RE.test(name)) return 'archive';
  return 'other';
}

function maskUrl(url) {
  return String(url ?? '').replace(/\/\/[^@/]+@/, '//***@');
}

async function shell(cmd, args, cwd) {
  const { execFile } = await import('node:child_process');
  return new Promise((resolve) => {
    execFile(cmd, args, { cwd, timeout: 8000, maxBuffer: 1 << 20 }, (err, stdout) => {
      resolve(err ? '' : stdout.trim());
    });
  });
}

const TOOLS = [
  {
    name: 'archive_inventory',
    description:
      'List archive and backup files (zip/tar/7z/img/bak/...) under a root, newest first, with size and mtime. Metadata only — never extracts or reads contents.',
    inputSchema: {
      type: 'object',
      properties: {
        root: { type: 'string', description: 'Absolute path under /home/athul. Default /home/athul.' },
        maxDepth: { type: 'integer', minimum: 1, maximum: 8, default: 4 },
        limit: { type: 'integer', minimum: 1, maximum: 200, default: 40 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'credential_sweep',
    description:
      'Find credential-class files (MFA backup codes, private keys, .env, tokens, authkeys) under a root. Returns path, size, mode, class, and a chmod recommendation. It never reads or returns file contents.',
    inputSchema: {
      type: 'object',
      properties: {
        root: { type: 'string', description: 'Absolute path under /home/athul. Default /home/athul.' },
        maxDepth: { type: 'integer', minimum: 1, maximum: 8, default: 4 },
        limit: { type: 'integer', minimum: 1, maximum: 200, default: 60 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'git_inventory',
    description:
      'Inventory git checkouts under a root: remote URL (credentials masked), current branch, and count of uncommitted paths.',
    inputSchema: {
      type: 'object',
      properties: {
        root: { type: 'string', description: 'Absolute path under /home/athul. Default /home/athul.' },
        maxDepth: { type: 'integer', minimum: 1, maximum: 6, default: 3 },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 40 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'search_mentions',
    description:
      'Search text files for a literal needle (case-insensitive) and return path:line matches. Credential-class files are listed but their lines are redacted.',
    inputSchema: {
      type: 'object',
      properties: {
        needle: { type: 'string', minLength: 3, maxLength: 64 },
        root: { type: 'string', description: 'Absolute path under /home/athul. Default /home/athul.' },
        maxMatches: { type: 'integer', minimum: 1, maximum: 100, default: 25 },
        maxDepth: { type: 'integer', minimum: 1, maximum: 8, default: 4 },
      },
      required: ['needle'],
      additionalProperties: false,
    },
  },
  {
    name: 'github_public_profile',
    description: 'Read the public GitHub profile fields for a handle via the unauthenticated GitHub API.',
    inputSchema: {
      type: 'object',
      properties: { login: { type: 'string', minLength: 1, maxLength: 39 } },
      required: ['login'],
      additionalProperties: false,
    },
  },
  {
    name: 'account_recovery_plan',
    description:
      'Return the legitimate account-recovery checklist (email reset, backup codes, support escalation) for an account you own. Refuses bypass, cracking, or session-theft requests.',
    inputSchema: {
      type: 'object',
      properties: {
        handle: { type: 'string' },
        emailHint: { type: 'string', description: 'Candidate bound email, optional.' },
      },
      additionalProperties: false,
    },
  },
];

async function archiveInventory({ root, maxDepth = 4, limit = 40 }) {
  const base = resolveRoot(root);
  const files = await walk(base, { maxDepth, fileFilter: (n) => ARCHIVE_RE.test(n) });
  const rows = [];
  for (const f of files) {
    const st = await fs.stat(f).catch(() => null);
    if (!st) continue;
    rows.push({ path: f, sizeBytes: st.size, mtime: st.mtime.toISOString(), class: classify(path.basename(f)) });
  }
  rows.sort((a, b) => b.mtime.localeCompare(a.mtime));
  return { root: base, scanned: files.length, archives: rows.slice(0, limit) };
}

async function credentialSweep({ root, maxDepth = 4, limit = 60 }) {
  const base = resolveRoot(root);
  const files = await walk(base, {
    maxDepth,
    fileFilter: (n) => !['other', 'archive'].includes(classify(n)),
  });
  const rows = [];
  for (const f of files) {
    const cls = classify(path.basename(f));
    const st = await fs.stat(f).catch(() => null);
    if (!st) continue;
    const mode = (st.mode & 0o777).toString(8).padStart(3, '0');
    const worldReadable = Boolean(st.mode & 0o004);
    rows.push({
      path: f,
      class: cls,
      sizeBytes: st.size,
      mode,
      recommendation: worldReadable ? `chmod 600 ${JSON.stringify(f)}` : 'mode ok',
    });
  }
  rows.sort((a, b) => (a.mode === '600' ? 1 : 0) - (b.mode === '600' ? 1 : 0));
  return {
    root: base,
    scanned: files.length,
    findings: rows.slice(0, limit),
    note: 'Contents were never read. Rotate any secret whose value may have appeared in chat, shell history, or logs.',
  };
}

async function gitInventory({ root, maxDepth = 3, limit = 40 }) {
  const base = resolveRoot(root);
  const repos = await findGitRepos(base, maxDepth);
  const rows = [];
  for (const repo of repos.slice(0, limit)) {
    const remote = await shell('git', ['-C', repo, 'remote', 'get-url', 'origin'], repo);
    const branch = await shell('git', ['-C', repo, 'branch', '--show-current'], repo);
    const status = await shell('git', ['-C', repo, 'status', '--porcelain'], repo);
    rows.push({
      path: repo,
      branch: branch || '(detached)',
      remote: remote ? maskUrl(remote) : null,
      dirtyPaths: status ? status.split('\n').length : 0,
    });
  }
  return { root: base, repos: rows };
}

async function searchMentions({ needle, root, maxMatches = 25, maxDepth = 4 }) {
  const base = resolveRoot(root);
  const files = await walk(base, { maxDepth, maxEntries: 20000 });
  const hits = [];
  const lower = needle.toLowerCase();
  for (const f of files) {
    if (hits.length >= maxMatches) break;
    const cls = classify(path.basename(f));
    const st = await fs.stat(f).catch(() => null);
    if (!st || st.size > 4 << 20) continue;
    let text;
    try {
      text = await fs.readFile(f, 'utf8');
    } catch {
      continue;
    }
    if (text.includes('\u0000')) continue;
    if (!text.toLowerCase().includes(lower)) continue;
    if (cls !== 'other' && cls !== 'archive') {
      hits.push({ path: f, class: cls, lines: ['[redacted: credential-class file]'] });
      continue;
    }
    const lines = text
      .split('\n')
      .map((l, i) => ({ l, i }))
      .filter(({ l }) => l.toLowerCase().includes(lower))
      .slice(0, 3)
      .map(({ l, i }) => `${i + 1}: ${l.trim().slice(0, 200)}`);
    hits.push({ path: f, class: cls, lines });
  }
  return { needle, root: base, matches: hits };
}

async function githubPublicProfile({ login }) {
  const res = await fetch(`https://api.github.com/users/${encodeURIComponent(login)}`, {
    headers: { accept: 'application/vnd.github+json', 'user-agent': 'homelab-forensics-mcp' },
  });
  if (res.status === 404) return { login, exists: false };
  if (!res.ok) throw fail(`GitHub API ${res.status}`);
  const d = await res.json();
  return {
    login: d.login,
    exists: true,
    name: d.name,
    createdAt: d.created_at,
    updatedAt: d.updated_at,
    publicRepos: d.public_repos,
    blog: d.blog || null,
    location: d.location || null,
    email: d.email || null,
  };
}

function recoveryPlan({ handle, emailHint }) {
  return {
    handle: handle ?? null,
    emailHint: emailHint ?? null,
    allowed: ['email password reset', 'single-use MFA backup code', 'GitHub Support lost-access form', 'SSH key or billing proof of ownership'],
    steps: [
      '1. https://github.com/password_reset — submit the bound email; the mailed code proves ownership.',
      '2. If the password is known: sign in, then 2FA -> "Use a backup code" (each code is single-use).',
      '3. If the email is lost: https://support.github.com/contact -> lost access to email/2FA; attach an SSH key registered on the account, billing receipts, or commit authorship.',
      '4. After entry: reset the password, regenerate backup codes, store them 0600, revoke old tokens.',
    ],
    refused: [
      'credential cracking or hash attacks',
      'session/cookie/token theft',
      'captcha bypass or automated signup',
      'social engineering support staff',
    ],
    note: 'Automating signup or bypassing auth violates GitHub Terms of Service. Recovery works only through the account owner\'s verified channels.',
  };
}

const HANDLERS = {
  archive_inventory: archiveInventory,
  credential_sweep: credentialSweep,
  git_inventory: gitInventory,
  search_mentions: searchMentions,
  github_public_profile: githubPublicProfile,
  account_recovery_plan: recoveryPlan,
};

async function callTool(name, args) {
  const handler = HANDLERS[name];
  if (!handler) throw fail(`unknown tool: ${name}`);
  const value = await handler(args ?? {});
  return { content: [{ type: 'text', text: JSON.stringify(value, null, 2) }] };
}

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function rpcError(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER,
        instructions:
          'Local forensics for /home/athul: archive inventory, credential-class sweep (metadata only), git inventory, mention search, public GitHub lookups, and legitimate account-recovery guidance.',
      },
    });
    return;
  }
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') return;
  if (method === 'ping') return send({ jsonrpc: '2.0', id, result: {} });
  if (method === 'tools/list') return send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
  if (method === 'resources/list') return send({ jsonrpc: '2.0', id, result: { resources: [] } });
  if (method === 'prompts/list') return send({ jsonrpc: '2.0', id, result: { prompts: [] } });
  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments ?? {};
    try {
      const result = await callTool(name, args);
      send({ jsonrpc: '2.0', id, result });
    } catch (err) {
      if (err?.isToolError) {
        send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: `error: ${err.message}` }], isError: true } });
      } else {
        rpcError(id, -32603, String(err?.message ?? err));
      }
    }
    return;
  }
  if (id !== undefined) rpcError(id, -32601, `method not found: ${method}`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return rpcError(null, -32700, 'parse error');
  }
  handle(msg).catch((err) => {
    if (msg?.id !== undefined) rpcError(msg.id, -32603, String(err?.message ?? err));
  });
});
