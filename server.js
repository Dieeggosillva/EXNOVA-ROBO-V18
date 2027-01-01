'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const WebSocket = require('ws');
const { WebSocketServer } = WebSocket;

const root = __dirname;
const port = Number(process.env.PORT || 3000);
const API = 'https://api.derivws.com';
const AUTH = 'https://auth.deriv.com/oauth2';
const CLIENT_ID = process.env.DERIV_OAUTH_CLIENT_ID || process.env.DERIV_CLIENT_ID || '';
const REDIRECT_URI = process.env.DERIV_OAUTH_REDIRECT_URI || process.env.DERIV_REDIRECT_URI || '';
const CLIENT_SECRET = process.env.DERIV_CLIENT_SECRET || '';
const FRONTEND_URL = process.env.FRONTEND_URL || 'https://dieeggosillva.github.io/EXNOVA-ROBO-V18/';
const FRONTEND_ORIGIN = new URL(FRONTEND_URL).origin;
const RENDER_ORIGIN = 'https://exnova-robo-v18.onrender.com';
const pending = new Map();
const sessions = new Map();
const allowedSymbols = new Set([
  '1HZ100V','1HZ75V','1HZ50V','1HZ25V','1HZ10V','1HZ15V','1HZ30V','1HZ90V',
  'stpRNG','stpRNG2','stpRNG3','stpRNG4','stpRNG5',
  'JD10','JD25','JD50','JD75','JD100','R_10','R_25','R_50','R_75','R_100'
]);

function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}
function cookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').map(v => v.trim()).filter(Boolean).map(v => {
    const i = v.indexOf('=');
    return [v.slice(0, i), decodeURIComponent(v.slice(i + 1))];
  }));
}
function sessionFor(req) {
  const sid = cookies(req).v18sid;
  const s = sid ? sessions.get(sid) : null;
  if (s && s.expiresAt > Date.now()) return s;
  if (sid && s) { closeTradeConnection(s); sessions.delete(sid); }
  return null;
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', c => {
      raw += c;
      if (raw.length > 1e5) reject(new Error('Corpo muito grande'));
    });
    req.on('end', () => {
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch { reject(new Error('JSON inválido')); }
    });
    req.on('error', reject);
  });
}
function classifyAccount(a) {
  const type = String(a.account_type || a.type || '').toLowerCase();
  const login = String(a.loginid || a.login_id || '').toUpperCase();
  if (a.is_demo === true || a.is_virtual === true || ['demo','virtual'].includes(type) || login.startsWith('VRTC')) return 'demo';
  if (a.is_demo === false || a.is_virtual === false || ['real','เงินจริง','cash'].includes(type) || login.startsWith('CR')) return 'real';
  return null;
}
async function derivAccounts(token) {
  const r = await fetch(`${API}/trading/v1/options/accounts`, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } });
  const raw = await r.text();
  let j;
  try { j = raw ? JSON.parse(raw) : {}; }
  catch { throw new Error(`Resposta não JSON da Deriv ao listar contas (HTTP ${r.status}; ${r.headers.get('content-type') || 'tipo não informado'}).`); }
  if (!r.ok) throw new Error(j?.errors?.[0]?.message || j?.error_description || j?.error || `Deriv respondeu HTTP ${r.status}`);
  const d = j.data;
  const list = Array.isArray(d) ? d : (d?.accounts || d?.items || j.accounts || []);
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
function closeTradeConnection(s, preserveContract = false) {
  if (s.tradeClient && s.tradeClient.readyState === WebSocket.OPEN) s.tradeClient.close(1000, 'Conta alterada');
  if (s.tradeWs && s.tradeWs.readyState < WebSocket.CLOSING) s.tradeWs.close();
  s.tradeClient = null;
  s.tradeWs = null;
  if (s.tradeHeartbeat) clearInterval(s.tradeHeartbeat);
  s.tradeHeartbeat = null;
  s.tradeAccount = null;
  s.proposalCache?.clear(); s.prequoteRequests?.clear(); s.prequoteConfig = null;
  if (s.prequoteTimer) clearInterval(s.prequoteTimer);
  s.prequoteTimer = null;
  if (!preserveContract) { s.pendingOrder = null; s.activeContractId = null; }
}
function sendClient(s, data) {
  if (s.tradeClient && s.tradeClient.readyState === WebSocket.OPEN) {
    s.tradeClient.send(JSON.stringify(data));
  }
}
function sendUpstream(s, payload) {
  if (!s.tradeWs || s.tradeWs.readyState !== WebSocket.OPEN) throw new Error('A conexão de negociação com a Deriv não está aberta.');
  s.tradeWs.send(JSON.stringify(payload));
}
function proposalKey(s, order) {
  return JSON.stringify([s.tradeAccount?.id, s.tradeAccount?.currency, order.direction, Number(order.amount), Number(order.duration), order.duration_unit, order.symbol]);
}
function prepareProposals(s, config) {
  if (!s.tradeWs || s.tradeWs.readyState !== WebSocket.OPEN || !s.tradeAccount || s.pendingOrder || s.activeContractId) return;
  const amount = Number(config.amount), duration = Number(config.duration);
  const unit = String(config.duration_unit || ''), symbol = String(config.underlying_symbol || '');
  if (!Number.isFinite(amount) || amount < 0.35 || !allowedSymbols.has(symbol) ||
      !Number.isSafeInteger(duration) || !((unit === 't' && duration >= 1 && duration <= 10) || (unit === 's' && duration >= 5 && duration <= 60))) return;
  s.prequoteConfig = { amount, duration, duration_unit: unit, symbol };
  if (!s.prequoteTimer) {
    s.prequoteTimer = setInterval(() => {
      if (!s.prequoteConfig || s.pendingOrder || s.activeContractId || !s.tradeWs || s.tradeWs.readyState !== WebSocket.OPEN) return;
      prepareProposals(s, s.prequoteConfig);
    }, 700);
    s.prequoteTimer.unref?.();
  }
  for (const direction of ['CALL', 'PUT']) {
    const order = { direction, amount, duration, duration_unit: unit, symbol };
    const key = proposalKey(s, order);
    const cached = s.proposalCache?.get(key);
    // Renova antes da janela de uso expirar, sem aguardar o clique do usuário.
    if (cached && Date.now() - cached.createdAt < 1200) continue;
    const requestInFlight = [...(s.prequoteRequests?.values() || [])].some(v => v.key === key);
    if (requestInFlight) continue;
    const reqId = ++s.nextReqId;
    s.prequoteRequests.set(reqId, { key, order, createdAt: Date.now() });
    try {
      sendUpstream(s, { proposal: 1, amount, basis: 'stake', contract_type: direction,
        currency: s.tradeAccount.currency, duration, duration_unit: unit,
        underlying_symbol: symbol, req_id: reqId });
    } catch (e) { s.prequoteRequests.delete(reqId); }
  }
}
function handleUpstreamMessage(s, raw) {
  let msg;
  try { msg = JSON.parse(String(raw)); } catch { return; }

  if (msg.error) {
    const reqId = Number(msg.req_id);
    if (s.prequoteRequests?.has(reqId)) {
      s.prequoteRequests.delete(reqId);
      return; // Falha ao preparar cotação não é uma tentativa de compra.
    }
    if (s.pendingOrder) {
      sendClient(s, { msg_type: 'manual_error', error: { message: msg.error.message || 'A Deriv recusou a entrada.' } });
      s.pendingOrder = null;
    } else sendClient(s, msg);
    return;
  }

  if (msg.msg_type === 'proposal' && msg.proposal && s.prequoteRequests?.has(Number(msg.req_id))) {
    const prepared = s.prequoteRequests.get(Number(msg.req_id));
    s.prequoteRequests.delete(Number(msg.req_id));
    const proposalId = msg.proposal.id;
    const askPrice = Number(msg.proposal.ask_price);
    if (proposalId && Number.isFinite(askPrice) && askPrice > 0 && !s.pendingOrder && !s.activeContractId) {
      s.proposalCache.set(prepared.key, { proposalId, askPrice, payout: Number(msg.proposal.payout), createdAt: Date.now(), order: prepared.order });
      while (s.proposalCache.size > 8) s.proposalCache.delete(s.proposalCache.keys().next().value);
    }
    return;
  }

  if (msg.msg_type === 'proposal' && msg.proposal && s.pendingOrder?.phase === 'proposal') {
    const order = s.pendingOrder;
    const proposalId = msg.proposal.id;
    const askPrice = Number(msg.proposal.ask_price);
    const payout = Number(msg.proposal.payout);
    if (!proposalId || !Number.isFinite(askPrice) || askPrice <= 0) {
      s.pendingOrder = null;
      sendClient(s, { msg_type: 'manual_error', error: { message: 'A Deriv retornou uma proposta inválida. Nenhuma compra foi enviada.' } });
      return;
    }
    order.phase = 'buy';
    order.proposalId = proposalId;
    order.askPrice = askPrice;
    sendClient(s, {
      msg_type: 'manual_proposal',
      proposal: {
        direction: order.direction, amount: order.amount, ask_price: askPrice,
        payout: Number.isFinite(payout) ? payout : null,
        duration: order.duration, duration_unit: order.duration_unit,
        currency: s.tradeAccount.currency, symbol: order.symbol
      }
    });
    // A compra só é iniciada porque o usuário acabou de clicar CALL ou PUT.
    sendUpstream(s, { buy: proposalId, price: askPrice });
    return;
  }

  if (msg.msg_type === 'buy' && msg.buy && s.pendingOrder?.phase === 'buy') {
    const contractId = String(msg.buy.contract_id || '');
    if (!contractId) {
      s.pendingOrder = null;
      sendClient(s, { msg_type: 'manual_error', error: { message: 'A Deriv não informou o contrato comprado.' } });
      return;
    }
    s.activeContractId = contractId;
    s.pendingOrder = null;
    s.proposalCache?.clear();
    sendClient(s, msg);
    try { sendUpstream(s, { proposal_open_contract: 1, contract_id: Number(contractId), subscribe: 1 }); }
    catch (e) { sendClient(s, { msg_type: 'manual_error', error: { message: 'A compra foi enviada, mas não foi possível acompanhar o contrato: ' + e.message } }); }
    return;
  }

  if (msg.msg_type === 'proposal_open_contract' && msg.proposal_open_contract) {
    const c = msg.proposal_open_contract;
    if (s.activeContractId && String(c.contract_id) === s.activeContractId) {
      const sold = c.is_sold === 1 || c.is_sold === true;
      const status = String(c.status || '').toLowerCase();
      if (sold || status === 'won' || status === 'lost') {
        s.activeContractId = null;
        s.proposalCache?.clear();
        if (s.prequoteConfig) setTimeout(() => prepareProposals(s, s.prequoteConfig), 250);
      }
    }
    sendClient(s, msg);
    return;
  }

  sendClient(s, msg);
}
async function connectTradeAccount(s, accountId, requestedType, preserveContract = false) {
  if (!['demo', 'real'].includes(requestedType)) throw new Error('Selecione explicitamente uma conta DEMO ou REAL.');
  const accounts = await derivAccounts(s.token);
  const account = accounts.find(a => a.id === accountId && a.account_type === requestedType);
  if (!account) throw new Error(`A conta selecionada não foi identificada como ${requestedType.toUpperCase()}.`);
  const r = await fetch(`${API}/trading/v1/options/accounts/${encodeURIComponent(account.id)}/otp`, {
    method: 'POST', headers: { Authorization: `Bearer ${s.token}` }
  });
  const j = await r.json();
  if (!r.ok || !j?.data?.url) throw new Error(j?.errors?.[0]?.message || `Falha ao criar conexão ${requestedType.toUpperCase()} (HTTP ${r.status})`);
  const expectedPath = requestedType === 'demo' ? '/ws/demo' : '/ws/real';
  if (!j.data.url.includes(expectedPath)) throw new Error(`A Deriv não devolveu um endereço ${requestedType.toUpperCase()}. Nenhuma ordem foi habilitada.`);

  closeTradeConnection(s, preserveContract);
  const upstream = new WebSocket(j.data.url);
  s.tradeWs = upstream;
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Tempo esgotado ao conectar à Deriv.')), 15000);
    upstream.once('open', () => { clearTimeout(timeout); resolve(); });
    upstream.once('error', err => { clearTimeout(timeout); reject(err); });
  });
  s.tradeAccount = { id: account.id, loginid: account.loginid, currency: account.currency, account_type: requestedType };
  s.lastTradeMessageAt = Date.now();
  s.lastTradePingAt = Date.now();
  upstream.on('message', data => { s.lastTradeMessageAt = Date.now(); handleUpstreamMessage(s, data); });
  s.tradeHeartbeat = setInterval(() => {
    if (s.tradeWs !== upstream || upstream.readyState !== WebSocket.OPEN) return;
    if (Date.now() - (s.lastTradeMessageAt || 0) > 50000) {
      console.warn('Deriv sem resposta ao heartbeat; encerrando conexão para permitir reconexão.');
      upstream.terminate();
      return;
    }
    try { upstream.send(JSON.stringify({ ping: 1 })); s.lastTradePingAt = Date.now(); } catch (e) { console.error('Deriv heartbeat falhou:', e.message); upstream.terminate(); }
  }, 15000);
  if (preserveContract && s.activeContractId) {
    try { upstream.send(JSON.stringify({ proposal_open_contract: 1, contract_id: Number(s.activeContractId), subscribe: 1 })); }
    catch (e) { console.error('Falha ao retomar acompanhamento do contrato:', e.message); }
  }
  upstream.on('close', () => {
    if (s.tradeWs !== upstream) return;
    if (s.tradeHeartbeat) clearInterval(s.tradeHeartbeat);
    s.tradeHeartbeat = null;
    s.tradeWs = null;
    s.pendingOrder = null;
    sendClient(s, { msg_type: 'trade_connection_closed', account_type: requestedType });
  });
  upstream.on('error', err => {
    console.error('Deriv trade websocket error:', err.message);
    sendClient(s, { msg_type: 'manual_error', error: { message: 'A conexão de negociação com a Deriv apresentou erro.' } });
  });
  return s.tradeAccount;
}
function handleClientTradeMessage(s, raw) {
  let msg;
  try { msg = JSON.parse(String(raw)); } catch { return sendClient(s, { msg_type: 'manual_error', error: { message: 'Comando inválido.' } }); }
  if (msg.type === 'prepare_proposals') {
    if (!s.tradeWs || s.tradeWs.readyState !== WebSocket.OPEN || !s.tradeAccount) return;
    prepareProposals(s, msg);
    return;
  }
  if (msg.type !== 'manual_order') return sendClient(s, { msg_type: 'manual_error', error: { message: 'Comando não permitido no canal manual.' } });
  if (!s.tradeWs || s.tradeWs.readyState !== WebSocket.OPEN || !s.tradeAccount) {
    return sendClient(s, { msg_type: 'manual_error', error: { message: 'Conecte a conta Deriv selecionada antes de operar.' } });
  }
  if (s.pendingOrder || s.activeContractId) {
    return sendClient(s, { msg_type: 'manual_error', error: { message: 'Aguarde a operação atual terminar antes de abrir outra.' } });
  }
  const direction = String(msg.direction || '').toUpperCase();
  const amount = Number(msg.amount);
  const duration = Number(msg.duration);
  const durationUnit = String(msg.duration_unit || '');
  const symbol = String(msg.underlying_symbol || '');
  if (!['CALL', 'PUT'].includes(direction)) return sendClient(s, { msg_type: 'manual_error', error: { message: 'Direção inválida. Use CALL ou PUT.' } });
  if (!Number.isFinite(amount) || amount < 0.35) return sendClient(s, { msg_type: 'manual_error', error: { message: 'O valor mínimo de entrada é 0,35 na moeda da conta.' } });
  if (!allowedSymbols.has(symbol)) return sendClient(s, { msg_type: 'manual_error', error: { message: 'Ativo não permitido nesta versão do painel.' } });
  if (!Number.isSafeInteger(duration) || !((durationUnit === 't' && duration >= 1 && duration <= 10) || (durationUnit === 's' && duration >= 5 && duration <= 60))) {
    return sendClient(s, { msg_type: 'manual_error', error: { message: 'Duração inválida. Use de 1 a 10 ticks ou de 5 a 60 segundos.' } });
  }
  const order = { direction, amount, duration, duration_unit: durationUnit, symbol };
  const key = proposalKey(s, order);
  const prepared = s.proposalCache?.get(key);
  if (prepared && Date.now() - prepared.createdAt <= 1800) {
    s.proposalCache.delete(key);
    s.pendingOrder = { phase: 'buy', ...order, proposalId: prepared.proposalId, askPrice: prepared.askPrice };
    sendClient(s, { msg_type: 'manual_proposal', proposal: { direction, amount, ask_price: prepared.askPrice,
      payout: Number.isFinite(prepared.payout) ? prepared.payout : null, duration, duration_unit: durationUnit,
      currency: s.tradeAccount.currency, symbol, prepared: true } });
    try { sendUpstream(s, { buy: prepared.proposalId, price: prepared.askPrice }); }
    catch (e) { s.pendingOrder = null; sendClient(s, { msg_type: 'manual_error', error: { message: e.message } }); }
    return;
  }
  s.pendingOrder = { phase: 'proposal', ...order };
  try {
    sendUpstream(s, { proposal: 1, amount, basis: 'stake', contract_type: direction,
      currency: s.tradeAccount.currency, duration, duration_unit: durationUnit,
      underlying_symbol: symbol, req_id: ++s.nextReqId });
  } catch (e) {
    s.pendingOrder = null;
    sendClient(s, { msg_type: 'manual_error', error: { message: e.message } });
  }
}
async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;
  const origin = req.headers.origin || '';
  const requestOrigin = `https://${req.headers.host || ''}`;
  const allowedOrigins = new Set([FRONTEND_ORIGIN, RENDER_ORIGIN, requestOrigin]);
  const isApiPath = p.startsWith('/api/');
  if (origin && allowedOrigins.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');
    res.setHeader('Vary', 'Origin');
  }
  if (isApiPath && origin && !allowedOrigins.has(origin)) return send(res, 403, { error: 'Origem não autorizada para acessar a API.' });
  if (isApiPath && req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  // Endpoint simples para confirmar qual versão do backend está respondendo.
  if (req.method === 'GET' && p === '/health') {
    return send(res, 200, {
      status: 'online',
      project: 'EXNOVA ROBÔ V18 — Central de Sinais',
      version: '18.6.3',
      runtime: 'node',
      manualTrading: true,
      apiRoutes: ['/api/auth/start', '/api/auth/status', '/api/accounts', '/api/trade/otp', '/api/trade/socket']
    });
  }

  if (req.method === 'GET' && p === '/api/diagnostics') {
    return send(res, 200, {
      ok: true,
      version: '18.6.3',
      service: 'EXNOVA-ROBO-V18',
      apiBase: RENDER_ORIGIN,
      requestOrigin: origin || null,
      frontendOrigin: FRONTEND_ORIGIN,
      oauthConfigured: !!(CLIENT_ID && REDIRECT_URI),
      routes: ['/health', '/api/diagnostics', '/api/auth/start', '/api/auth/status', '/api/accounts', '/api/trade/otp']
    });
  }

  if (req.method === 'GET' && p === '/api/auth/status') {
    const s = sessionFor(req);
    return send(res, 200, { connected: !!s, accountModes: ['demo', 'real'] });
  }

  if (req.method === 'GET' && p === '/api/auth/start') {
    if (!CLIENT_ID || !REDIRECT_URI) return send(res, 503, { error: 'Configure DERIV_OAUTH_CLIENT_ID e DERIV_OAUTH_REDIRECT_URI no Render antes de conectar.' });
    const state = crypto.randomBytes(24).toString('hex');
    const verifier = crypto.randomBytes(48).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    pending.set(state, { verifier, createdAt: Date.now() });
    const authUrl = new URL(`${AUTH}/auth`);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
    authUrl.searchParams.set('scope', 'trade');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    return send(res, 200, { url: authUrl.toString() });
  }

  if (req.method === 'GET' && (p === '/oauth/callback' || p === '/oauth/deriv/callback')) {
    const state = url.searchParams.get('state');
    const code = url.searchParams.get('code');
    const pendingAuth = state && pending.get(state);
    if (state) pending.delete(state);
    if (!pendingAuth || Date.now() - pendingAuth.createdAt > 600000 || !code) {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Autorização inválida ou expirada. Volte ao robô e tente conectar novamente.');
    }
    const form = new URLSearchParams({
      grant_type: 'authorization_code', client_id: CLIENT_ID, code,
      code_verifier: pendingAuth.verifier, redirect_uri: REDIRECT_URI
    });
    if (CLIENT_SECRET) form.set('client_secret', CLIENT_SECRET);
    const tokenResponse = await fetch(`${AUTH}/token`, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' }, body: form
    });
    const tokenRaw = await tokenResponse.text();
    let tokenData;
    try { tokenData = tokenRaw ? JSON.parse(tokenRaw) : {}; }
    catch { throw new Error(`A Deriv retornou uma resposta não JSON na troca OAuth (HTTP ${tokenResponse.status}; ${tokenResponse.headers.get('content-type') || 'tipo não informado'}).`); }
    if (!tokenResponse.ok || !tokenData.access_token) {
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('A Deriv não concluiu a autorização: ' + (tokenData.error_description || tokenData.error || 'falha na troca do código.'));
    }
    const sid = crypto.randomBytes(32).toString('hex');
    const tokenLifetimeSeconds = Math.max(60, Number(tokenData.expires_in || 3600));
    sessions.set(sid, { token: tokenData.access_token, expiresAt: Date.now() + tokenLifetimeSeconds * 1000,
      tradeWs: null, tradeClient: null, tradeAccount: null, pendingOrder: null, activeContractId: null,
      proposalCache: new Map(), prequoteRequests: new Map(), nextReqId: 1000, prequoteConfig: null, prequoteTimer: null, lastTradeMessageAt: 0 });
    const secure = req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted;
    res.writeHead(302, {
      Location: FRONTEND_URL + (FRONTEND_URL.includes('?') ? '&' : '?') + 'deriv_auth=ok',
      'Set-Cookie': `v18sid=${sid}; HttpOnly; SameSite=None; Path=/; Max-Age=${tokenLifetimeSeconds}; Secure`,
      'Cache-Control': 'no-store'
    });
    return res.end();
  }

  if (req.method === 'POST' && p === '/api/auth/logout') {
    const sid = cookies(req).v18sid;
    const s = sid ? sessions.get(sid) : null;
    if (s) closeTradeConnection(s);
    if (sid) sessions.delete(sid);
    return send(res, 200, { ok: true }, { 'Set-Cookie': 'v18sid=; HttpOnly; SameSite=None; Secure; Path=/; Max-Age=0' });
  }

  if (req.method === 'GET' && p === '/api/accounts') {
    const s = sessionFor(req);
    if (!s) return send(res, 401, { error: 'Sessão Deriv expirada. Conecte novamente.' });
    try { return send(res, 200, { accounts: await derivAccounts(s.token) }); }
    catch (e) { return send(res, 502, { error: e.message }); }
  }

  if (req.method === 'POST' && p === '/api/trade/otp') {
    const s = sessionFor(req);
    if (!s) return send(res, 401, { error: 'Sessão Deriv expirada. Conecte novamente.' });
    try {
      const body = await readBody(req);
      const requestedType = String(body.account_type || '').toLowerCase();
      if (requestedType === 'real' && body.real_confirmed !== true) return send(res, 403, { error: 'Confirme a habilitação da conta REAL no painel antes de conectar.' });
      const accountId = String(body.account_id || '');
      const preserveContract = body.reconnect === true && s.tradeAccount?.id === accountId && s.tradeAccount?.account_type === requestedType;
      const account = await connectTradeAccount(s, accountId, requestedType, preserveContract);
      return send(res, 200, { connected: true, currency: account.currency, account: account.loginid || account.id, account_type: account.account_type });
    } catch (e) {
      closeTradeConnection(s);
      return send(res, 502, { error: e.message || 'Falha ao conectar a conta Deriv.' });
    }
  }

  if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
    fs.readFile(path.join(root, 'index.html'), (err, data) => {
      if (err) { res.writeHead(500); return res.end('Falha ao carregar o painel.'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(data);
    });
    return;
  }

  if (p.startsWith('/api/')) return send(res, 404, { error: 'Rota de API não encontrada.', path: p, version: '18.6.3' });
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end('Not found');
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(e => {
    console.error('Request error:', e.message);
    if (!res.headersSent) {
      const pathname = String(req.url || '').split('?')[0];
      if (pathname.startsWith('/api/')) send(res, 500, { error: 'Erro interno da API.', detail: e.message || 'Falha inesperada.', version: '18.6.3' });
      else send(res, 500, { error: 'Erro interno do servidor.' });
    }
  });
});
const tradeWss = new WebSocketServer({ noServer: true });
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname !== '/api/trade/socket') { socket.destroy(); return; }
  const s = sessionFor(req);
  if (!s || !s.tradeWs || s.tradeWs.readyState !== WebSocket.OPEN) { socket.destroy(); return; }
  const origin = req.headers.origin;
  if (origin) { try { const allowed = new Set([FRONTEND_ORIGIN, RENDER_ORIGIN, `https://${req.headers.host}`]); if (!allowed.has(new URL(origin).origin)) { socket.destroy(); return; } } catch { socket.destroy(); return; } }
  tradeWss.handleUpgrade(req, socket, head, client => {
    if (s.tradeClient && s.tradeClient.readyState === WebSocket.OPEN) s.tradeClient.close(1000, 'Nova conexão do painel');
    s.tradeClient = client;
    client.isAlive = true;
    client.on('pong', () => { client.isAlive = true; });
    client.on('message', raw => handleClientTradeMessage(s, raw));
    const clientHeartbeat = setInterval(() => {
      if (client.readyState !== WebSocket.OPEN) { clearInterval(clientHeartbeat); return; }
      if (!client.isAlive) { clearInterval(clientHeartbeat); client.terminate(); return; }
      client.isAlive = false;
      try { client.ping(); } catch { clearInterval(clientHeartbeat); client.terminate(); }
    }, 20000);
    client.on('close', () => { clearInterval(clientHeartbeat); if (s.tradeClient === client) s.tradeClient = null; });
    client.on('error', () => { clearInterval(clientHeartbeat); if (s.tradeClient === client) s.tradeClient = null; });
    client.send(JSON.stringify({ msg_type: 'trade_connected', account_type: s.tradeAccount.account_type, currency: s.tradeAccount.currency }));
  });
});
server.listen(port, '0.0.0.0', () => console.log('V18 Central de Sinais 18.6.3 disponível na porta ' + port));
