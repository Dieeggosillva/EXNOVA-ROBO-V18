'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const root = __dirname;
const port = Number(process.env.PORT || 3000);
const API = 'https://api.derivws.com';
const AUTH = 'https://auth.deriv.com/oauth2';
const CLIENT_ID = process.env.DERIV_CLIENT_ID || '';
const REDIRECT_URI = process.env.DERIV_REDIRECT_URI || '';
const CLIENT_SECRET = process.env.DERIV_CLIENT_SECRET || '';
const pending = new Map();
const sessions = new Map();
function send(res, status, body, headers = {}) { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }); res.end(JSON.stringify(body)); }
function cookies(req) { return Object.fromEntries((req.headers.cookie || '').split(';').map(v => v.trim()).filter(Boolean).map(v => { const i = v.indexOf('='); return [v.slice(0, i), decodeURIComponent(v.slice(i + 1))]; })); }
function sessionFor(req) { const sid = cookies(req).v18sid; return sid ? sessions.get(sid) : null; }
function readBody(req) { return new Promise((resolve, reject) => { let raw = ''; req.on('data', c => { raw += c; if (raw.length > 1e5) reject(new Error('Corpo muito grande')); }); req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error('JSON inválido')); } }); req.on('error', reject); }); }
function classifyAccount(a) {
  const type = String(a.account_type || a.type || '').toLowerCase();
  const login = String(a.loginid || a.login_id || '').toUpperCase();
  if (a.is_demo === true || a.is_virtual === true || ['demo','virtual'].includes(type) || login.startsWith('VRTC')) return 'demo';
  if (a.is_demo === false || a.is_virtual === false || ['real','เงินจริง','cash'].includes(type) || login.startsWith('CR')) return 'real';
  return null;
}
async function derivAccounts(token) {
  const r = await fetch(`${API}/trading/v1/options/accounts`, { headers: { Authorization: `Bearer ${token}` } });
  const j = await r.json();
  if (!r.ok) throw new Error(j?.errors?.[0]?.message || `Deriv respondeu HTTP ${r.status}`);
  const d = j.data; const list = Array.isArray(d) ? d : (d?.accounts || d?.items || j.accounts || []);
  return list.map(a => {
    const account_type = classifyAccount(a);
    return {
      id: String(a.id || a.account_id || a.loginid || a.login_id || ''),
      loginid: String(a.loginid || a.login_id || ''),
      currency: String(a.currency || 'USD'),
      account_type,
      balance: a.balance ?? null
    };
  }).filter(a => a.id && a.account_type);
}
async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`); const p = url.pathname;
  if (req.method === 'GET' && p === '/api/auth/status') { const s = sessionFor(req); return send(res, 200, { connected: !!s && s.expiresAt > Date.now(), demoOnly: false, accountModes: ['demo','real'] }); }
  if (req.method === 'GET' && p === '/api/auth/start') {
    if (!CLIENT_ID || !REDIRECT_URI) return send(res, 503, { error: 'Configure DERIV_CLIENT_ID e DERIV_REDIRECT_URI nas variáveis do servidor antes de conectar.' });
    const state = crypto.randomBytes(24).toString('hex'); const verifier = crypto.randomBytes(48).toString('base64url'); const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    pending.set(state, { verifier, createdAt: Date.now() }); const authUrl = new URL(`${AUTH}/auth`);
    authUrl.searchParams.set('response_type', 'code'); authUrl.searchParams.set('client_id', CLIENT_ID); authUrl.searchParams.set('redirect_uri', REDIRECT_URI); authUrl.searchParams.set('scope', 'trade'); authUrl.searchParams.set('state', state); authUrl.searchParams.set('code_challenge', challenge); authUrl.searchParams.set('code_challenge_method', 'S256');
    return send(res, 200, { url: authUrl.toString() });
  }
  if (req.method === 'GET' && p === '/oauth/callback') {
    const state = url.searchParams.get('state'); const code = url.searchParams.get('code'); const pendingAuth = state && pending.get(state); if (state) pending.delete(state);
    if (!pendingAuth || Date.now() - pendingAuth.createdAt > 600000 || !code) { res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Autorização inválida ou expirada. Volte ao robô e tente conectar novamente.'); }
    const form = new URLSearchParams({ grant_type: 'authorization_code', client_id: CLIENT_ID, code, code_verifier: pendingAuth.verifier, redirect_uri: REDIRECT_URI }); if (CLIENT_SECRET) form.set('client_secret', CLIENT_SECRET);
    const tokenResponse = await fetch(`${AUTH}/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form }); const tokenData = await tokenResponse.json();
    if (!tokenResponse.ok || !tokenData.access_token) { res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('A Deriv não concluiu a autorização: ' + (tokenData.error_description || tokenData.error || 'falha na troca do código.')); }
    const sid = crypto.randomBytes(32).toString('hex'); sessions.set(sid, { token: tokenData.access_token, expiresAt: Date.now() + Number(tokenData.expires_in || 0) * 1000 });
    const secure = req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted; res.writeHead(302, { Location: '/?deriv_auth=ok', 'Set-Cookie': `v18sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.max(60, Number(tokenData.expires_in || 3600))}${secure ? '; Secure' : ''}`, 'Cache-Control': 'no-store' }); return res.end();
  }
  if (req.method === 'POST' && p === '/api/auth/logout') { const sid = cookies(req).v18sid; if (sid) sessions.delete(sid); return send(res, 200, { ok: true }, { 'Set-Cookie': 'v18sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0' }); }
  if (req.method === 'GET' && p === '/api/accounts') {
    const s = sessionFor(req); if (!s || s.expiresAt <= Date.now()) return send(res, 401, { error: 'Sessão Deriv expirada. Conecte novamente.' });
    try { return send(res, 200, { accounts: await derivAccounts(s.token) }); } catch (e) { return send(res, 502, { error: e.message }); }
  }
  if (req.method === 'POST' && p === '/api/trade/otp') {
    const s = sessionFor(req); if (!s || s.expiresAt <= Date.now()) return send(res, 401, { error: 'Sessão Deriv expirada. Conecte novamente.' });
    try {
      const body = await readBody(req); const accountId = String(body.account_id || ''); const requestedType = String(body.account_type || '').toLowerCase();
      if (!['demo','real'].includes(requestedType)) return send(res, 400, { error: 'Selecione explicitamente uma conta DEMO ou REAL.' });
      const accounts = await derivAccounts(s.token); const account = accounts.find(a => a.id === accountId && a.account_type === requestedType);
      if (!account) return send(res, 403, { error: `A conta selecionada não foi identificada como ${requestedType.toUpperCase()}.` });
      const r = await fetch(`${API}/trading/v1/options/accounts/${encodeURIComponent(account.id)}/otp`, { method: 'POST', headers: { Authorization: `Bearer ${s.token}` } }); const j = await r.json();
      if (!r.ok || !j?.data?.url) throw new Error(j?.errors?.[0]?.message || `Falha ao criar conexão ${requestedType.toUpperCase()} (HTTP ${r.status})`);
      const expectedPath = requestedType === 'demo' ? '/ws/demo' : '/ws/real';
      if (!j.data.url.includes(expectedPath)) throw new Error(`A Deriv não devolveu um endereço ${requestedType.toUpperCase()}. Nenhuma ordem foi habilitada.`);
      return send(res, 200, { url: j.data.url, currency: account.currency, account: account.loginid || account.id, account_type: requestedType });
    } catch (e) { return send(res, 502, { error: e.message }); }
  }
  if (req.method === 'GET' && (p === '/' || p === '/index.html')) { fs.readFile(path.join(root, 'index.html'), (err, data) => { if (err) { res.writeHead(500); return res.end('Falha ao carregar o painel.'); } res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(data); }); return; }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Not found');
}
http.createServer((req, res) => { handle(req, res).catch(e => { console.error('Request error:', e.message); if (!res.headersSent) send(res, 500, { error: 'Erro interno do servidor.' }); }); }).listen(port, '0.0.0.0', () => console.log('V18 Central de Sinais 18.5.8 disponível na porta ' + port));
