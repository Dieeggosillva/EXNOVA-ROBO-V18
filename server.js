'use strict';


const http = require('http');
const { AsyncLocalStorage } = require('async_hooks');
const crypto = require('crypto');
const WebSocket = require('ws');
const nodemailer = require('nodemailer');
const { WebSocketServer } = WebSocket;
const { Pool } = require('pg');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);


const DATABASE_URL = process.env.DATABASE_URL || '';
const db = DATABASE_URL ? new Pool({ connectionString: DATABASE_URL, max: 5, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000, ...(process.env.DATABASE_SSL === 'true' ? { ssl: { rejectUnauthorized: false } } : {}) }) : null;
let databaseReady = false;
const SESSION_DAYS = 30;


if (db) db.on('error', err => {
  databaseReady = false;
  console.error('PostgreSQL pool error:', err.message);
});


function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}
function encryptionKey() {
  const key = Buffer.from(TOKEN_ENCRYPTION_KEY, 'base64');
  if (key.length !== 32) throw new Error('DERIV_TOKEN_ENCRYPTION_KEY precisa ser uma chave Base64 de 32 bytes.');
  return key;
}
function encryptSecret(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  return [iv.toString('base64'), cipher.getAuthTag().toString('base64'), encrypted.toString('base64')].join('.');
}
function decryptSecret(value) {
  const [ivB64, tagB64, dataB64] = String(value || '').split('.');
  if (!ivB64 || !tagB64 || !dataB64) throw new Error('Credencial Deriv armazenada em formato inválido.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64')), decipher.final()]).toString('utf8');
}
function base64url(buffer) { return Buffer.from(buffer).toString('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function bearer(req) {
  const value = String(req.headers.authorization || '');
  const match = value.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}
function safeUser(row) {
  return {
    id: Number(row.id),
    email: row.email,
    name: row.display_name || '',
    role: row.role,
    plan: row.plan,
    status: row.status
  };
}
async function passwordHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scrypt(String(password), salt, 64);
  return 'scrypt$' + salt + '$' + derived.toString('hex');
}
async function passwordMatches(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt' || !/^[a-f0-9]{32}$/i.test(parts[1]) || !/^[a-f0-9]{128}$/i.test(parts[2])) return false;
  const derived = await scrypt(String(password), parts[1], 64);
  const expected = Buffer.from(parts[2], 'hex');
  return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
}
function newSessionToken() {
  return crypto.randomBytes(32).toString('base64url');
}
async function createSession(userId) {
  const token = newSessionToken();
  await db.query(
    'INSERT INTO app_sessions (token_hash,user_id,expires_at) VALUES ($1,$2,NOW()+($3 * INTERVAL \'1 day\'))',
    [sha256(token), userId, SESSION_DAYS]
  );
  return token;
}
async function initializeDatabase() {
  if (!db) throw new Error('DATABASE_URL não configurada.');
  await db.query(`
    CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin','user')),
      plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free','premium')),
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_login_at TIMESTAMPTZ
    );
    ALTER TABLE app_users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;
    CREATE TABLE IF NOT EXISTS activation_codes (
      id BIGSERIAL PRIMARY KEY,
      code_hash CHAR(64) NOT NULL UNIQUE,
      plan TEXT NOT NULL CHECK (plan IN ('free','premium')),
      max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses > 0),
      uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0),
      expires_at TIMESTAMPTZ,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS app_sessions (
      id BIGSERIAL PRIMARY KEY,
      token_hash CHAR(64) NOT NULL UNIQUE,
      user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE TABLE IF NOT EXISTS robot_daily_results (
      user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      mode TEXT NOT NULL CHECK (mode IN ('DEMO','REAL')),
      day DATE NOT NULL,
      net_profit NUMERIC(14,2) NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, mode, day)
    );
    CREATE INDEX IF NOT EXISTS robot_daily_results_day_idx ON robot_daily_results(day);
    CREATE TABLE IF NOT EXISTS deriv_credentials (
      user_id BIGINT PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE,
      access_token_enc TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      connected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS deriv_oauth_states (
      state_hash CHAR(64) PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      verifier_enc TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS deriv_oauth_states_expiry_idx ON deriv_oauth_states(expires_at);
    CREATE INDEX IF NOT EXISTS app_users_status_idx ON app_users(status);
    CREATE INDEX IF NOT EXISTS activation_codes_active_idx ON activation_codes(active);
    CREATE INDEX IF NOT EXISTS app_sessions_user_idx ON app_sessions(user_id);
    CREATE INDEX IF NOT EXISTS app_sessions_expiry_idx ON app_sessions(expires_at);
  `);
  const adminEmail = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const adminPassword = String(process.env.ADMIN_PASSWORD || '');
  if (adminEmail || adminPassword) {
    if (!adminEmail || !/^\S+@\S+\.\S+$/.test(adminEmail) || adminPassword.length < 12) {
      throw new Error('Configure ADMIN_EMAIL válido e ADMIN_PASSWORD com pelo menos 12 caracteres.');
    }
    const existing = await db.query('SELECT id FROM app_users WHERE email=$1', [adminEmail]);
    if (existing.rows.length) {
      const hash = await passwordHash(adminPassword);
      await db.query("UPDATE app_users SET role='admin',status='active',password_hash=$1,updated_at=NOW() WHERE id=$2", [hash, existing.rows[0].id]);
    } else {
      const hash = await passwordHash(adminPassword);
      await db.query("INSERT INTO app_users(email,display_name,password_hash,role,plan,status) VALUES($1,'Administrador',$2,'admin','premium','active')", [adminEmail, hash]);
    }
  }
  databaseReady = true;
  console.log('PostgreSQL conectado; tabelas de contas, códigos e sessões verificadas.');
  return true;
}
function emailTransporter() {
  const user = String(process.env.SMTP_USER || '').trim();
  const pass = String(process.env.SMTP_PASS || '').replace(/\s+/g, '');
  if (!user || !pass) throw new Error('Envio de e-mail não configurado no servidor.');
  const port = Number(process.env.SMTP_PORT || 465);
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST || 'smtp.gmail.com',
    port,
    secure: String(process.env.SMTP_SECURE || 'true').toLowerCase() === 'true',
    auth: { user, pass },
    connectionTimeout: 15000,
    greetingTimeout: 10000,
    socketTimeout: 20000
  });
}
function escapeEmailHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}
async function sendActivationCodeEmail(to, code, plan, expiresAt) {
  const transporter = emailTransporter();
  const fromAddress = String(process.env.EMAIL_FROM || process.env.SMTP_USER || '').trim();
  const planLabel = plan === 'premium' ? 'Premium' : 'Gratuito';
  const expiryText = expiresAt
    ? new Date(expiresAt).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' })
    : 'Sem prazo de expiração definido';
  const safeCode = escapeEmailHtml(code);
  await transporter.sendMail({
    from: `Exnova Robô V18 <${fromAddress}>`,
    to,
    subject: 'Seu código de ativação — Exnova Robô V18',
    text: `Olá!\n\nSeu código de ativação do Exnova Robô V18 é: ${code}\n\nPlano: ${planLabel}\nValidade: ${expiryText}\n\nUse esse código no cadastro do robô. Não compartilhe com outras pessoas.\n\nEquipe Exnova Robô V18`,
    html: `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#182230"><h2>Exnova Robô V18</h2><p>Olá!</p><p>Seu código de ativação é:</p><div style="font-size:24px;font-weight:bold;letter-spacing:1px;padding:16px;background:#f1f5f9;border-radius:8px;text-align:center">${safeCode}</div><p><b>Plano:</b> ${planLabel}<br><b>Validade:</b> ${escapeEmailHtml(expiryText)}</p><p>Use esse código no cadastro do robô. Não compartilhe com outras pessoas.</p><p>Equipe Exnova Robô V18</p></div>`
  });
}
async function createActivationCode(plan, maxUses, expiresInDays) {
  if (!db) throw new Error('Banco de dados indisponível.');
  if (!['free','premium'].includes(plan)) throw new Error('Plano inválido.');
  const code = 'EXV18-' + crypto.randomBytes(6).toString('hex').toUpperCase();
  const expires = expiresInDays > 0 ? new Date(Date.now() + expiresInDays * 86400000) : null;
  await db.query(
    'INSERT INTO activation_codes(code_hash,plan,max_uses,expires_at) VALUES($1,$2,$3,$4)',
    [sha256(code), plan, maxUses, expires]
  );
  return { code, plan, maxUses, expiresAt: expires };
}
async function registerUser(body) {
  if (!db || !databaseReady) throw new Error('Banco de dados ainda não está pronto.');
  const name = String(body.name || '').trim().slice(0,80);
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  const activationCode = String(body.activationCode || '').trim().toUpperCase();
  if (!name || !/^\S+@\S+\.\S+$/.test(email)) throw new Error('Informe nome e e-mail válidos.');
  if (password.length < 12) throw new Error('A senha deve ter pelo menos 12 caracteres.');
  if (!/^EXV18-[A-F0-9]{12}$/.test(activationCode)) throw new Error('Informe um código de ativação válido.');
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const codeResult = await client.query(
      'SELECT * FROM activation_codes WHERE code_hash=$1 AND active=TRUE AND uses<max_uses AND (expires_at IS NULL OR expires_at>NOW()) FOR UPDATE',
      [sha256(activationCode)]
    );
    if (!codeResult.rows.length) throw new Error('Código inválido, expirado ou sem usos disponíveis.');
    const code = codeResult.rows[0];
    const hash = await passwordHash(password);
    const userResult = await client.query(
      "INSERT INTO app_users(email,display_name,password_hash,role,plan,status) VALUES($1,$2,$3,'user',$4,'active') RETURNING id,email,display_name,role,plan,status",
      [email, name, hash, code.plan]
    );
    await client.query('UPDATE activation_codes SET uses=uses+1,active=(uses+1<max_uses) WHERE id=$1', [code.id]);
    const token = newSessionToken();
    await client.query('INSERT INTO app_sessions(token_hash,user_id,expires_at) VALUES($1,$2,NOW()+($3 * INTERVAL \'1 day\'))', [sha256(token), userResult.rows[0].id, SESSION_DAYS]);
    await client.query('COMMIT');
    return { token, user: safeUser(userResult.rows[0]) };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    if (err.code === '23505') throw new Error('Este e-mail já possui cadastro. Faça login.');
    throw err;
  } finally { client.release(); }
}
async function loginUser(body) {
  if (!db || !databaseReady) throw new Error('Banco de dados ainda não está pronto.');
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  const result = await db.query('SELECT * FROM app_users WHERE email=$1 LIMIT 1', [email]);
  const user = result.rows[0];
  if (!user || !(await passwordMatches(password, user.password_hash))) throw new Error('E-mail ou senha incorretos.');
  if (user.status !== 'active') throw new Error('Esta conta está suspensa. Entre em contato com o administrador.');
  const token = await createSession(user.id);
  await db.query('UPDATE app_users SET last_login_at=NOW() WHERE id=$1', [user.id]);
  return { token, user: safeUser(user) };
}
async function authUser(req) {
  if (!db || !databaseReady) return null;
  const token = bearer(req);
  if (!token) return null;
  const result = await db.query(
    `SELECT u.* FROM app_sessions s JOIN app_users u ON u.id=s.user_id
     WHERE s.token_hash=$1 AND s.expires_at>NOW() AND u.status='active' LIMIT 1`,
    [sha256(token)]
  );
  return result.rows[0] || null;
}




function saoPauloDayKey(date = new Date()) {
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(date);
  const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}
async function readDailyProfit(userId, mode, day = saoPauloDayKey()) {
  if (!db || !databaseReady) throw new Error('Banco de dados indisponível para consultar a meta diária.');
  const result = await db.query('SELECT net_profit FROM robot_daily_results WHERE user_id=$1 AND mode=$2 AND day=$3::date LIMIT 1', [userId, mode, day]);
  return Number(result.rows[0]?.net_profit || 0);
}
async function addDailyProfit(userId, mode, profit, day = saoPauloDayKey()) {
  if (!db || !databaseReady) throw new Error('Banco de dados indisponível para registrar o resultado diário.');
  const result = await db.query(`
    INSERT INTO robot_daily_results(user_id,mode,day,net_profit,updated_at)
    VALUES($1,$2,$3::date,ROUND($4::numeric,2),NOW())
    ON CONFLICT(user_id,mode,day) DO UPDATE
      SET net_profit=ROUND(robot_daily_results.net_profit + EXCLUDED.net_profit,2), updated_at=NOW()
    RETURNING net_profit
  `, [userId, mode, day, profit]);
  return Number(result.rows[0].net_profit);
}

const PORT = Number(process.env.PORT || 3000);
const DERIV_OAUTH_CLIENT_ID = process.env.DERIV_OAUTH_CLIENT_ID || '357JSmMoYx85P5vphA1im';
const DERIV_OAUTH_REDIRECT_URI = process.env.DERIV_OAUTH_REDIRECT_URI || 'https://exnova-robo-v18-backend.onrender.com/oauth/deriv/callback';
const FRONTEND_URL = process.env.FRONTEND_URL || 'https://dieeggosillva.github.io/EXNOVA-ROBO-V18/';
const TOKEN_ENCRYPTION_KEY = process.env.DERIV_TOKEN_ENCRYPTION_KEY || ''; 
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://dieeggosillva.github.io').split(',').map(x => x.trim()).filter(Boolean);
const ALLOWED_SYMBOLS = Object.freeze({ '1HZ100V':'Volatility 100 (1s)', '1HZ75V':'Volatility 75 (1s)', '1HZ50V':'Volatility 50 (1s)', '1HZ25V':'Volatility 25 (1s)', '1HZ10V':'Volatility 10 (1s)', 'stpRNG':'Step Index 100', 'stpRNG2':'Step Index 200', 'stpRNG3':'Step Index 300', 'stpRNG4':'Step Index 400', 'stpRNG5':'Step Index 500', 'JD10':'Jump 10', 'JD25':'Jump 25', 'JD50':'Jump 50', 'JD75':'Jump 75', 'JD100':'Jump 100', '1HZ15V':'Volatility 15 (1s)', '1HZ30V':'Volatility 30 (1s)', '1HZ90V':'Volatility 90 (1s)', 'R_10':'Volatility 10', 'R_25':'Volatility 25', 'R_50':'Volatility 50', 'R_75':'Volatility 75', 'R_100':'Volatility 100' });
const DEFAULT_SYMBOLS = Object.freeze(Object.keys(ALLOWED_SYMBOLS));
const DEFAULT_SYMBOL = '1HZ100V';
const MIN_STAKE = 0.35;
// REAL permanece disponível conforme autorização expressa do proprietário; exige confirmação textual no painel.
const ALLOW_REAL_TRADING = true;
const MAX_CONCURRENT_ENGINES = Math.max(1, Math.min(50, Number(process.env.MAX_CONCURRENT_ENGINES) || 10));
const MAX_GALES = 15;
const PUBLIC_WS_URL = 'wss://api.derivws.com/trading/v1/options/ws/public';
const UPSTREAM_PING_INTERVAL_MS = 25000;
// Reinicia somente o feed de mercado que ficar sem atualizar as velas M1.
const MARKET_STALE_TIMEOUT_MS = 150000;
const MARKET_WATCHDOG_INTERVAL_MS = 15000;
// Centraliza os pedidos de histórico M1 para evitar rajadas de ticks_history.
const HISTORY_REQUEST_INTERVAL_MS = Math.max(1500, Number(process.env.DERIV_HISTORY_INTERVAL_MS) || 2000);
const HISTORY_RETRY_LIMIT = 6;
const HISTORY_RETRY_COOLDOWN_MS = 120000;
const marketHistoryQueue = [];
let marketHistoryQueueTimer = null;
let lastMarketHistoryRequestAt = 0;
const PROPOSAL_TIMEOUT_MS = 20000;
const BUY_TIMEOUT_MS = 20000;
const sessions = new Map();
const RATE = new Map();
const engineContext = new AsyncLocalStorage();
const engines = new Map();
function engineForUser(userId) {
  const key = String(userId);
  let engine = engines.get(key);
  if (!engine) { engine = { userId: Number(userId), robot: null, starting: false }; engines.set(key, engine); }
  return engine;
}
function currentEngine() { return engineContext.getStore() || null; }
function currentRobot() { return currentEngine()?.robot || null; }
function engineIsBusy(engine) {
  const state=engine?.robot;
  const cycles=Object.values(state?.cycles||{});
  return !!(engine?.starting || state?.running || cycles.some(c=>c.activeContractId||c.buyPending||c.buyUncertain||c.proposalPending) || state?.tradeWs || Object.values(state?.markets||{}).some(m=>m.ws));
}
function setCurrentRobot(value) { const engine=currentEngine(); if(!engine) throw new Error('Contexto do motor não identificado.'); engine.robot=value; }
function isRobotStarting() { return !!currentEngine()?.starting; }
function setRobotStarting(value) { const engine=currentEngine(); if(!engine) throw new Error('Contexto do motor não identificado.'); engine.starting=!!value; }
function stopEngineForUser(userId, reason) {
  const engine=engines.get(String(userId));
  if(engine?.robot) engineContext.run(engine,()=>stopRobot(reason));
}
const robot = new Proxy(Object.create(null), {
  get(_target, property) { return currentRobot()?.[property]; },
  set(_target, property, value) { const state=currentRobot(); if(!state) throw new Error('Motor do usuário não inicializado.'); state[property]=value; return true; }
});


function json(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}
function originAllowed(origin) { return !!origin && ALLOWED_ORIGINS.includes(origin); }
function rateAllowed(req) {
  const key = req.socket.remoteAddress || 'unknown'; const now = Date.now();
  const item = RATE.get(key) || { start: now, count: 0 };
  if (now - item.start > 60000) { item.start = now; item.count = 0; }
  item.count++; RATE.set(key, item); return item.count <= 60;
}
function normalizeMode(mode) { const value=String(mode || 'DEMO').toUpperCase(); if(value!=='DEMO'&&value!=='REAL') throw new Error('Modo inválido. Selecione DEMO ou REAL.'); return value; }
async function tokenForUserMode(userId, mode) {
  if (!DERIV_OAUTH_CLIENT_ID || !DERIV_OAUTH_REDIRECT_URI) throw new Error('OAuth Deriv não configurado no servidor.');
  if (!TOKEN_ENCRYPTION_KEY) throw new Error('DERIV_TOKEN_ENCRYPTION_KEY não configurada no Render.');
  if (!db || !databaseReady) throw new Error('Banco de dados indisponível.');
  const result = await db.query('SELECT access_token_enc, expires_at FROM deriv_credentials WHERE user_id=$1 LIMIT 1', [userId]);
  const row = result.rows[0];
  if (!row) throw new Error('Conecte sua própria conta Deriv antes de continuar.');
  if (new Date(row.expires_at).getTime() <= Date.now() + 30000) throw new Error('Sua autorização Deriv expirou. Conecte novamente sua conta.');
  return decryptSecret(row.access_token_enc);
}
async function derivRequest(path, method = 'GET', mode = 'DEMO', userId) {
  const token = await tokenForUserMode(userId, mode);
  const response = await fetch('https://api.derivws.com' + path, {
    method,
    headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
    cache: 'no-store'
  });
  let body = {}; try { body = await response.json(); } catch (_) {}
  if (!response.ok) throw new Error(body?.errors?.[0]?.message || body?.error?.message || body?.message || ('Deriv HTTP ' + response.status));
  return body;
}
function extractData(body) { return body && body.data ? body.data : body; }
function accountType(a) { return String(a?.account_type || a?.accountType || a?.type || '').toLowerCase(); }
function accountId(a) { return a?.account_id || a?.accountId || a?.id || null; }
async function getAccount(mode = 'DEMO', userId) {
  const selected = normalizeMode(mode);
  const body = await derivRequest('/trading/v1/options/accounts', 'GET', selected, userId); const data = extractData(body);
  const list = Array.isArray(data) ? data : Array.isArray(data?.accounts) ? data.accounts : [];
  const expected = selected.toLowerCase();
  const a = list.find(x => accountType(x) === expected || (expected === 'demo' && String(x?.is_demo).toLowerCase() === 'true'));
  if (!a || !accountId(a)) throw new Error('Nenhuma conta Options ' + selected + ' foi encontrada na conta Deriv autorizada.');
  return { id: String(accountId(a)), accountType: expected, currency: a.currency || 'USD', loginid: a.loginid || a.login_id || '' };
}
async function getWsUrl(id, mode = 'DEMO', userId) {
  const selected = normalizeMode(mode);
  const body = await derivRequest('/trading/v1/options/accounts/' + encodeURIComponent(id) + '/otp', 'POST', selected, userId);
  const data = extractData(body); const url = data?.url || body?.url;
  const expectedPrefix = 'wss://api.derivws.com/trading/v1/options/ws/' + selected.toLowerCase();
  if (typeof url !== 'string' || !url.startsWith(expectedPrefix)) throw new Error('A Deriv não retornou um endereço WebSocket ' + selected + ' válido.');
  return url;
}
async function beginDerivOAuth(userId) {
  if (!db || !databaseReady) throw new Error('Banco de dados indisponível.');
  if (!TOKEN_ENCRYPTION_KEY) throw new Error('Configure DERIV_TOKEN_ENCRYPTION_KEY no Render antes de conectar contas.');
  if (!DERIV_OAUTH_CLIENT_ID) throw new Error('DERIV_OAUTH_CLIENT_ID não configurado.');
  const state = base64url(crypto.randomBytes(32));
  const verifier = base64url(crypto.randomBytes(48));
  const challenge = base64url(crypto.createHash('sha256').update(verifier).digest());
  await db.query('DELETE FROM deriv_oauth_states WHERE user_id=$1 OR expires_at<NOW()', [userId]);
  await db.query("INSERT INTO deriv_oauth_states(state_hash,user_id,verifier_enc,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL '10 minutes')", [sha256(state), userId, encryptSecret(verifier)]);
  const auth = new URL('https://auth.deriv.com/oauth2/auth');
  auth.search = new URLSearchParams({response_type:'code',client_id:DERIV_OAUTH_CLIENT_ID,redirect_uri:DERIV_OAUTH_REDIRECT_URI,scope:'trade',state,code_challenge:challenge,code_challenge_method:'S256'}).toString();
  return auth.toString();
}
async function finishDerivOAuth(code, state) {
  if (!db || !databaseReady) throw new Error('Banco de dados indisponível.');
  if (!code || !state) throw new Error('Retorno OAuth incompleto.');
  const client = await db.connect();
  let row;
  try {
    await client.query('BEGIN');
    const found = await client.query('SELECT * FROM deriv_oauth_states WHERE state_hash=$1 AND expires_at>NOW() FOR UPDATE', [sha256(state)]);
    if (!found.rows.length) throw new Error('Estado OAuth inválido, expirado ou já utilizado. Inicie a conexão novamente.');
    row = found.rows[0];
    await client.query('DELETE FROM deriv_oauth_states WHERE state_hash=$1', [sha256(state)]);
    await client.query('COMMIT');
  } catch (e) { await client.query('ROLLBACK').catch(()=>{}); throw e; }
  finally { client.release(); }
  const verifier = decryptSecret(row.verifier_enc);
  const form = new URLSearchParams({grant_type:'authorization_code',client_id:DERIV_OAUTH_CLIENT_ID,code,code_verifier:verifier,redirect_uri:DERIV_OAUTH_REDIRECT_URI});
  const response = await fetch('https://auth.deriv.com/oauth2/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:form.toString(),cache:'no-store'});
  const data = await response.json().catch(()=>({}));
  if (!response.ok || !data.access_token || !Number.isFinite(Number(data.expires_in))) throw new Error(data.error_description || data.error || 'A Deriv não confirmou a autorização OAuth.');
  const expiresAt = new Date(Date.now() + Number(data.expires_in)*1000);
  await db.query(`INSERT INTO deriv_credentials(user_id,access_token_enc,expires_at,connected_at,updated_at)
    VALUES($1,$2,$3,NOW(),NOW()) ON CONFLICT(user_id) DO UPDATE SET access_token_enc=EXCLUDED.access_token_enc,expires_at=EXCLUDED.expires_at,connected_at=NOW(),updated_at=NOW()`,
    [row.user_id, encryptSecret(data.access_token), expiresAt]);
  return Number(row.user_id);
}
function oauthResultPage(ok, message) {
  const safe = String(message).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  return '<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Exnova Robo V18</title><body style="font-family:Arial;background:#10151f;color:white;padding:32px;text-align:center"><h2>'+(ok?'Conta Deriv conectada':'Conexão não concluída')+'</h2><p>'+safe+'</p><p><a style="color:#7dd3fc" href="'+FRONTEND_URL+'">Voltar ao Exnova Robo V18</a></p></body></html>';
}
async function readBody(req) {
  return await new Promise((resolve, reject) => {
    let raw = ''; let settled = false;
    req.on('data', chunk => { if (settled) return; raw += chunk; if (raw.length > 20000) { settled = true; reject(new Error('Corpo muito grande.')); req.destroy(); } });
    req.on('end', () => { if (settled) return; try { resolve(raw ? JSON.parse(raw) : {}); } catch (_) { reject(new Error('JSON inválido.')); } });
    req.on('error', e => { if (!settled) reject(e); });
  });
}
function validConfig(c) {
  return c && Number.isFinite(Number(c.inicial)) && Number(c.inicial) >= MIN_STAKE &&
    Number.isFinite(Number(c.meta)) && Number(c.meta) > 0 &&
    Number.isFinite(Number(c.multiplicador)) && Number(c.multiplicador) >= 1 && Number(c.multiplicador) <= 10 &&
    Number.isInteger(Number(c.maxGales)) && Number(c.maxGales) >= 0 && Number(c.maxGales) <= MAX_GALES &&
    (c.stopWinAtivo !== true || (Number.isFinite(Number(c.stopWin)) && Number(c.stopWin) > 0)) &&
    (c.stopLossAtivo !== true || (Number.isFinite(Number(c.stopLoss)) && Number(c.stopLoss) > 0));
}
function emaSeries(values, period) {
  const out = []; const k = 2 / (period + 1); let prev = values[0];
  for (let i = 0; i < values.length; i++) { if (i === 0) prev = values[i]; else prev = values[i] * k + prev * (1 - k); out.push(prev); }
  return out;
}
function rsiSeries(values, period = 14) {
  const out = Array(values.length).fill(null); if (values.length <= period) return out;
  let gains = 0, losses = 0;
  for (let i = 1; i <= period; i++) { const d = values[i] - values[i - 1]; if (d > 0) gains += d; else losses -= d; }
  let avgGain = gains / period, avgLoss = losses / period;
  const calc = () => avgLoss === 0 ? (avgGain === 0 ? 50 : 100) : 100 - 100 / (1 + avgGain / avgLoss);
  out[period] = calc();
  for (let i = period + 1; i < values.length; i++) { const d = values[i] - values[i - 1]; avgGain = (avgGain * (period - 1) + Math.max(d, 0)) / period; avgLoss = (avgLoss * (period - 1) + Math.max(-d, 0)) / period; out[i] = calc(); }
  return out;
}
function buildM5(m1) {
  const groups = new Map();
  for (const v of [...m1].sort((a,b) => Date.parse(a.openTime) - Date.parse(b.openTime))) {
    const t = Date.parse(v.openTime); if (!Number.isFinite(t)) continue;
    const start = Math.floor(t / 300000) * 300000; if (!groups.has(start)) groups.set(start, []); groups.get(start).push(v);
  }
  const out = [];
  for (const start of [...groups.keys()].sort((a,b) => a-b)) {
    const g = groups.get(start).sort((a,b) => Date.parse(a.openTime) - Date.parse(b.openTime));
    if (g.length !== 5) continue;
    const ts = g.map(v => Date.parse(v.openTime));
    if (!ts.every((t,i) => (i === 0 || t - ts[i-1] === 60000) && Math.floor(t/300000)*300000 === start)) continue;
    out.push({ openTime: new Date(start).toISOString(), open: g[0].open, high: Math.max(...g.map(v=>v.high)), low: Math.min(...g.map(v=>v.low)), close: g[4].close });
  }
  return out;
}
function analyzeLatest(m1, m5) {
  if (m1.length < 22 || m5.length < 22) return [];
  const closes = m1.map(v => Number(v.close)); const closes5 = m5.map(v => Number(v.close));
  const e9 = emaSeries(closes,9), e21 = emaSeries(closes,21), rsi = rsiSeries(closes,14);
  const e9m5 = emaSeries(closes5,9), e21m5 = emaSeries(closes5,21), times5 = m5.map(v => Date.parse(v.openTime));
  function context(tClose) {
    let idx = -1; for (let j=0;j<times5.length;j++) { if (times5[j]+300000<=tClose) idx=j; else break; }
    if (idx < 3) return { valid:false, call:false, put:false, lateral:false };
    if (tClose-(times5[idx]+300000)>300000) return { valid:false, call:false, put:false, lateral:false };
    const close5=closes5[idx];
    return { valid:true, call:close5>e21m5[idx]&&e21m5[idx]>e21m5[idx-1], put:close5<e21m5[idx]&&e21m5[idx]<e21m5[idx-1], lateral:Math.abs(e9m5[idx]-e21m5[idx])<close5*0.00035&&Math.abs(e21m5[idx]-e21m5[idx-2])<close5*0.00025 };
  }
  let callLeft=0, putLeft=0, newCallLeft=0, newPutLeft=0; let latest=[];
  for (let i=0;i<m1.length;i++) {
    if (rsi[i]===null) continue;
    const t=Date.parse(m1[i].openTime); const ctx=Number.isFinite(t)?context(t+5000):{valid:false,call:false,put:false,lateral:false};
    const o=Number(m1[i].open), c=Number(m1[i].close), callTrend=ctx.valid&&ctx.call, putTrend=ctx.valid&&ctx.put, lateral=ctx.valid&&ctx.lateral;
    const callStrong=callTrend&&c>o&&c>e9[i]&&e9[i]>e21[i]&&rsi[i]>52;
    const putStrong=putTrend&&c<o&&c<e9[i]&&e9[i]<e21[i]&&rsi[i]<48;
    const preCallRaw=callTrend&&!lateral&&e9[i]>e21[i]&&rsi[i]>=47&&rsi[i]<=51&&!callStrong;
    const prePutRaw=putTrend&&!lateral&&e9[i]<e21[i]&&rsi[i]>=49&&rsi[i]<=53&&!putStrong;
    const preCall=preCallRaw&&callLeft<=0, prePut=prePutRaw&&putLeft<=0;
    if(preCall) callLeft=3; else if(callLeft>0) callLeft--;
    if(prePut) putLeft=3; else if(putLeft>0) putLeft--;
    const newPrePutRaw=putTrend&&!lateral&&e9[i]<e21[i]&&c<e21[i]&&c>o&&rsi[i]>=44&&rsi[i]<=52&&!putStrong;
    const newPreCallRaw=callTrend&&!lateral&&e9[i]>e21[i]&&c>e21[i]&&c<o&&rsi[i]>=48&&rsi[i]<=57&&!callStrong;
    const newPreCall=newPreCallRaw&&newCallLeft<=0, newPrePut=newPrePutRaw&&newPutLeft<=0;
    if(newPreCall) newCallLeft=5; else if(newCallLeft>0) newCallLeft--;
    if(newPrePut) newPutLeft=5; else if(newPutLeft>0) newPutLeft--;
    if(i===m1.length-1) {
      if(callStrong) latest.push('CALL CONFIRMADO'); if(putStrong) latest.push('PUT CONFIRMADO');
      if(preCall) latest.push('PRÉ-CALL ORIGINAL'); if(prePut) latest.push('PRÉ-PUT ORIGINAL');
      if(newPreCall) latest.push('PRÉ-CALL ESTRATÉGICO'); if(newPrePut) latest.push('PRÉ-PUT ESTRATÉGICO');
    }
  }
  return latest;
}
function candleFromDeriv(c) {
  const epoch=Number(c.open_time??c.epoch), open=Number(c.open), high=Number(c.high), low=Number(c.low), close=Number(c.close);
  if (!Number.isFinite(epoch)||![open,high,low,close].every(Number.isFinite)||high<low) return null;
  return { openTime:new Date(epoch*1000).toISOString(), open, high, low, close };
}
function cycleFor(symbol) { return robot?.cycles?.[symbol] || null; }
function cycleStake(symbol) { const c=cycleFor(symbol); return Number((robot.config.inicial*Math.pow(robot.config.multiplicador,c?.gale||0)).toFixed(2)); }
function parseDerivDuration(value) { const match=String(value||'').trim().match(/^(\d+)([smhd])$/i); if(!match)return null; const amount=Number(match[1]),unit=match[2].toLowerCase(),factor={s:1,m:60,h:3600,d:86400}[unit]; if(!Number.isSafeInteger(amount)||amount<=0||!factor)return null; return {duration:amount,duration_unit:unit,seconds:amount*factor,label:amount+unit}; }
function minimumAvailableDuration(available,direction) { const choices=(Array.isArray(available)?available:[]).filter(x=>String(x.contract_type||'').toUpperCase()===direction).map(x=>parseDerivDuration(x.min_contract_duration)).filter(Boolean).sort((a,b)=>a.seconds-b.seconds); return choices[0]||null; }
function activeTradeCounts() {
  const cycles=Object.values(robot?.cycles||{});
  return { contracts:cycles.filter(c=>c.activeContractId).length, buys:cycles.filter(c=>c.buyPending||c.buyUncertain).length, proposals:cycles.filter(c=>c.proposalPending).length };
}
function hasUnsettledTrades() { const x=activeTradeCounts(); return x.contracts>0||x.buys>0; }
function cycleCanContinueAfterStop(c) { return !!(c && !c.closed && (Number(c.gale||0)>0 || c.activeContractId || c.buyPending || c.buyUncertain)); }
function canScanSymbol(symbol) { const c=cycleFor(symbol); return !!(robot && c && !c.closed && (robot.running || (robot.stopping && cycleCanContinueAfterStop(c)))); }
function canEnterSymbol(symbol) { const c=cycleFor(symbol); if(robot?.singleEntryMode && (robot.entryConsumed || (robot.singleEntryReservedSymbol && robot.singleEntryReservedSymbol!==symbol))) return false; return !!(robot && c && !c.closed && !c.activeContractId && !c.buyPending && !c.buyUncertain && !c.proposalPending && (robot.running || (robot.stopping && Number(c.gale||0)>0))); }
function canConfirmPreparedEntry(symbol) { const c=cycleFor(symbol); if(!robot||!c||c.closed||c.activeContractId||c.buyPending||c.buyUncertain||robot.entryConsumed)return false; if(robot.singleEntryMode)return robot.running && (!robot.singleEntryReservedSymbol||robot.singleEntryReservedSymbol===symbol); return robot.running || (robot.stopping && Number(c.gale||0)>0); }
function hasDrainCycles() { return Object.values(robot?.cycles||{}).some(c=>robot?.stopping && !c.closed && Number(c.gale||0)>0 && !c.activeContractId && !c.buyPending && !c.buyUncertain); }
function finishGracefulStopIfDone() {
  if (!robot?.stopping) return;
  const waiting=Object.values(robot.cycles||{}).some(c=>cycleCanContinueAfterStop(c));
  if (!waiting && !hasUnsettledTrades()) {
    robot.stopping=false; robot.manualStop=true; robot.message='Robô parado. Todas as sequências de Gale foram concluídas.';
    logRobot(robot.message); cleanupRobot();
  }
}
function statusSnapshot() {
  if (!currentRobot()) return { running:false, starting:isRobotStarting(), busy:isRobotStarting(), mode:'DEMO', symbol:DEFAULT_SYMBOL, symbols:DEFAULT_SYMBOLS, initialStake:null, multiplier:null, nextStake:null, dailyProfit:0, dailyTarget:null, dailyTargetReached:false, activeContracts:0, cycles:{}, message:isRobotStarting()?'Preparando sessão':'Robô desligado' };
  const counts=activeTradeCounts();
  const starting=!!robot.awaitingInitialBalance && !robot.running && !!(robot.tradeWs||Object.values(robot.markets||{}).some(m=>m.ws));
  const busy=!!(isRobotStarting()||robot.running||robot.stopping||starting||counts.contracts||counts.buys||counts.proposals||robot.tradeWs||Object.values(robot.markets||{}).some(m=>m.ws));
  const cycles=Object.fromEntries(Object.entries(robot.cycles||{}).map(([symbol,c])=>[symbol,{status:c.status,gale:c.gale,maxGales:robot.config.maxGales,nextStake:cycleStake(symbol),direction:c.lastDirection||null,activeContractId:c.activeContractId||null,buyPending:!!c.buyPending,proposalPending:!!c.proposalPending,closed:!!c.closed,lastResult:c.lastResult||null}]));
  return { running:robot.running, stopping:robot.stopping===true, starting, busy, singleEntryMode:robot.singleEntryMode===true, entryConsumed:robot.entryConsumed===true, singleEntryReservedSymbol:robot.singleEntryReservedSymbol||null, analysisIntervalSeconds:5, contractDurationSeconds:null, contractDurationMode:'mínima disponível por ativo', symbol:robot.symbol, symbols:robot.symbols, activeSymbol:robot.activeSymbol||robot.symbol, mode:robot.mode, message:robot.message, account:robot.account, m1:Object.values(robot.markets||{}).reduce((n,m)=>n+m.m1.length,0), m5:Object.values(robot.markets||{}).reduce((n,m)=>n+m.m5.length,0), markets:Object.fromEntries(Object.entries(robot.markets||{}).map(([k,m])=>[k,{m1:m.m1.length,m5:m.m5.length,m5s:m.m5s?.length||0,lastSignal:m.lastSignal||[],connectionStatus:m.connectionStatus||'connecting',connectedAt:m.connectedAt||null,lastMessageAt:m.lastMessageAt||null,lastCandleAt:m.lastCandleAt||null,lastTickAt:m.lastTickAt||null,lastCandleOpenTime:m.lastCandleOpenTime||null,lastAnalyzedAt:m.lastAnalyzedAt||null,analysisCount:m.analysisCount||0,historyReceived:m.historyReceived===true,error:m.error||null,message:m.message||'',cycle:cycles[k]}])),
    operations:robot.operations, gale:null, maxGales:robot.config.maxGales, initialStake:robot.config.inicial, multiplier:robot.config.multiplicador, nextStake:null, profit:robot.profit, balance:robot.balance,
    dailyProfit:robot.dailyProfit, dailyTarget:robot.config.meta, dailyTargetReached:robot.dailyTargetReached===true, dailyDay:robot.dailyDay,
    initialBalance:robot.initialBalance, direction:robot.direction, activeContractId:null, activeContracts:counts.contracts, buyPending:counts.buys>0, buyUncertain:Object.values(robot.cycles||{}).some(c=>c.buyUncertain), proposalPending:counts.proposals>0, cycles, history:robot.history.slice(0,30), lastSignal:robot.lastSignal, lastSignalBySymbol:robot.lastSignalBySymbol, contractAvailability:robot.contractAvailability||{}, updatedAt:robot.updatedAt };
}
function logRobot(msg) { if (!currentRobot()) return; robot.history.unshift(new Date().toLocaleTimeString('pt-BR')+' — '+msg); robot.history=robot.history.slice(0,30); robot.updatedAt=Date.now(); }
function sendUpstream(obj) {
  if (!robot?.tradeWs || robot.tradeWs.readyState!==WebSocket.OPEN) throw new Error('Canal de negociação '+(robot?.mode||'DEMO')+' indisponível.');
  robot.tradeWs.send(JSON.stringify(obj));
}
function stopRobot(reason, keepContract=true, drainLossCycles=false) {
  if (!currentRobot()) return;
  if (drainLossCycles) {
    robot.running=false; robot.stopping=true; robot.manualStop=false; robot.reconnecting=false; robot.reconnectWasRunning=false;
    robot.message=reason || 'Parada solicitada — concluindo sequências com LOSS.';
    if (robot.candidateTimer) { clearTimeout(robot.candidateTimer); robot.candidateTimer=null; }
    robot.candidateQueue?.clear();
    for (const [symbol,c] of Object.entries(robot.cycles||{})) {
      for (const t of [c.proposalTimeout,c.balanceWaitTimer]) if(t) clearTimeout(t);
      c.proposalTimeout=null;c.balanceWaitTimer=null;c.proposalPending=false;c.pendingProposalReqId=null;
      c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.entryDeadline=null;
      if (c.buyPending || c.buyUncertain || c.activeContractId || Number(c.gale||0)>0) {
        if (!c.activeContractId && !c.buyPending && !c.buyUncertain) c.status='scanning';
      } else { c.closed=true;c.status='stopped'; }
      const m=robot.markets?.[symbol];
      if (!cycleCanContinueAfterStop(c) && m?.ws) { try { m.ws.close(); } catch(_){} }
    }
    for (const m of Object.values(robot.markets||{})) if(m.prefetchTimer){clearTimeout(m.prefetchTimer);m.prefetchTimer=null;}
    logRobot('Parada solicitada: novas sequências bloqueadas. Ativos com LOSS continuarão somente até WIN ou último Gale; ciclos sem LOSS serão encerrados.');
    finishGracefulStopIfDone();
    return;
  }
  robot.stopping=false; robot.manualStop=true; robot.reconnecting=false; robot.reconnectWasRunning=false; robot.running=false; robot.message=reason || 'Robô desligado';
  for (const c of Object.values(robot.cycles||{})) {
    if(c.proposalTimeout)clearTimeout(c.proposalTimeout);if(c.balanceWaitTimer)clearTimeout(c.balanceWaitTimer);
    c.proposalTimeout=null;c.balanceWaitTimer=null;c.proposalPending=false;c.pendingProposalReqId=null;
    c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.entryDeadline=null;
    if(c.status==='scanning'||c.status==='preparing')c.status='stopped';
  }
  if (robot.candidateTimer) { clearTimeout(robot.candidateTimer); robot.candidateTimer=null; }
  for (const m of Object.values(robot.markets||{})) { if(m.prefetchTimer){clearTimeout(m.prefetchTimer);m.prefetchTimer=null;} }
  if (hasUnsettledTrades()) { logRobot(robot.message+' As operações já abertas continuarão sendo acompanhadas até o resultado.'); for(const m of Object.values(robot.markets||{})){try{if(m.ws&&m.ws.readyState===WebSocket.OPEN)m.ws.close();}catch(_){}} return; }
  cleanupRobot();
}
function cleanupRobot() {
  if (!currentRobot()) return;
  for (const t of [robot.tradePing, robot.reconnectTimer, robot.candidateTimer]) if (t) { clearInterval(t); clearTimeout(t); }
  for (const c of Object.values(robot.cycles||{})) for(const t of [c.prefetchTimer,c.proposalTimeout,c.buyTimeout,c.balanceWaitTimer]) if(t){clearTimeout(t);clearInterval(t);}
  for (const m of Object.values(robot.markets||{})) { if(m.prefetchTimer)clearTimeout(m.prefetchTimer); if(m.publicPing)clearInterval(m.publicPing); if(m.watchdogTimer)clearInterval(m.watchdogTimer); if(m.reconnectTimer)clearTimeout(m.reconnectTimer); if(m.historyRetryTimer)clearTimeout(m.historyRetryTimer); m.prefetchTimer=m.publicPing=m.watchdogTimer=m.reconnectTimer=m.historyRetryTimer=null; m.historyRequestPending=false; m.historyQueued=false; try { if(m.ws && m.ws.readyState===WebSocket.OPEN)m.ws.close(); } catch (_) {} }
  try { if(robot.tradeWs && robot.tradeWs.readyState===WebSocket.OPEN)robot.tradeWs.close(); } catch (_) {}
  robot.markets={}; robot.tradeWs=null;
  robot.proposalRequests=new Map();robot.buyRequests=new Map();robot.contractOwners=new Map();robot.contractInfoRequests=new Map();robot.contractAvailability={};
}
function releaseSingleEntryReservation(symbol) { if(robot?.singleEntryMode && !robot.entryConsumed && robot.singleEntryReservedSymbol===symbol) robot.singleEntryReservedSymbol=null; }
function scheduleEntry(candidate) {
  const c=cycleFor(candidate.symbol);
  if (!canEnterSymbol(candidate.symbol) || !c || c.closed || c.activeContractId || c.buyPending || c.buyUncertain || c.proposalPending || robot.awaitingInitialBalance) return;
  if (robot.awaitingBalance) { logRobot('Sinal de '+ALLOWED_SYMBOLS[candidate.symbol]+' aguardando confirmação de saldo; não será enviado fora da janela de preparação.'); return; }
  if(robot.singleEntryMode && !robot.singleEntryReservedSymbol) robot.singleEntryReservedSymbol=candidate.symbol;
  if(robot.singleEntryMode && robot.singleEntryReservedSymbol!==candidate.symbol) return;
  const nextOpen=Date.parse(candidate.candleOpenTime)+5000;
  const entryDeadline=nextOpen+520;
  c.entryDeadline=entryDeadline;c.lastDirection=candidate.direction;c.status='preparing';
  robot.direction=candidate.direction;robot.symbol=candidate.symbol;robot.activeSymbol=candidate.symbol;
  c.prefetchedCandidate={...candidate,confirmed:false};c.prefetchProposal=null;c.prefetchConfirmed=false;c.prefetchRefreshCount=0;
  logRobot('Pré-sinal '+candidate.direction+' — '+ALLOWED_SYMBOLS[candidate.symbol]+' — '+candidate.score+'/100. Preparando contrato na menor duração disponível pela Deriv; compra somente após confirmação final.');
  requestProposal(candidate.direction,candidate.symbol,entryDeadline);
}
function requestProposal(direction, symbol, entryDeadline) {
  const c=cycleFor(symbol);
  if (!canEnterSymbol(symbol) || !c || c.closed || c.activeContractId || c.buyPending || c.proposalPending) return;
  if (!Number.isFinite(entryDeadline) || Date.now()>entryDeadline) { c.entryDeadline=null;c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Janela de entrada encerrada para '+ALLOWED_SYMBOLS[symbol]+'. Sinal descartado.');return; }
  if (!Object.prototype.hasOwnProperty.call(ALLOWED_SYMBOLS,symbol)) return stopRobot('Ativo do sinal inválido.');
  const amount=cycleStake(symbol);
  if (!Number.isFinite(amount)||amount<MIN_STAKE) { c.status='blocked';c.closed=true;releaseSingleEntryReservation(symbol);logRobot('Stake inválida em '+ALLOWED_SYMBOLS[symbol]+'. Ciclo encerrado por segurança.');return; }
  const duration=robot.contractAvailability?.[symbol]?.[direction];
  if(!duration){c.status='scanning';c.entryDeadline=null;c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;releaseSingleEntryReservation(symbol);logRobot('Sem duração temporal compatível para '+direction+' em '+ALLOWED_SYMBOLS[symbol]+'. Ativo ignorado até nova consulta de disponibilidade.');return;}
  c.proposalPending=true;c.lastDirection=direction;c.status='proposal_pending';
  robot.lastDirection=direction;robot.lastTradeSymbol=symbol;robot.symbol=symbol;robot.activeSymbol=symbol;
  const reqId=++robot.reqId;c.pendingProposalReqId=reqId;robot.proposalRequests.set(reqId,symbol);
  try {
    sendUpstream({ proposal:1, amount, basis:'stake', contract_type:direction, currency:'USD', duration:duration.duration, duration_unit:duration.duration_unit, underlying_symbol:symbol, req_id:reqId });
    const engineState=currentEngine();
    c.proposalTimeout=setTimeout(()=>{
      if(currentEngine()!==engineState||!c.proposalPending||c.pendingProposalReqId!==reqId)return;
      robot.proposalRequests.delete(reqId);c.proposalPending=false;c.pendingProposalReqId=null;c.proposalTimeout=null;c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(symbol);
      logRobot('Proposta sem resposta para '+ALLOWED_SYMBOLS[symbol]+'. Nenhuma compra enviada.');
    },PROPOSAL_TIMEOUT_MS);
    logRobot('Solicitando proposta '+direction+' em '+ALLOWED_SYMBOLS[symbol]+' — duração mínima disponível: '+duration.label+' — US$ '+amount.toFixed(2)+'.');
  } catch(e) { if(c.proposalTimeout)clearTimeout(c.proposalTimeout);robot.proposalRequests.delete(reqId);c.proposalTimeout=null;c.proposalPending=false;c.pendingProposalReqId=null;c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Falha na proposta de '+ALLOWED_SYMBOLS[symbol]+': '+e.message); }
}
function candidateScore(market, signals, direction, m5sOverride=null) {
  const sourceBars=Array.isArray(m5sOverride)?m5sOverride:market.m5s;
  const closes=sourceBars.map(v=>Number(v.close)), closes5=market.m5.map(v=>Number(v.close));
  if(closes.length<22||closes5.length<22)return 0;
  const e9=emaSeries(closes,9),e21=emaSeries(closes,21),rsi=rsiSeries(closes,14);
  const i=closes.length-1, candle=sourceBars[i], range=Math.max(1e-12,Number(candle.high)-Number(candle.low));
  const body=Math.abs(Number(candle.close)-Number(candle.open))/range;
  const r=Number(rsi[i]);
  const aligned=direction==='CALL'?(e9[i]>e21[i]&&Number(candle.close)>e21[i]):(e9[i]<e21[i]&&Number(candle.close)<e21[i]);
  const rsiQuality=direction==='CALL'?Math.max(0,1-Math.abs(r-49)/12):Math.max(0,1-Math.abs(r-51)/12);
  const candleQuality=direction==='CALL'?(Number(candle.close)>=Number(candle.open)?1:0.7):(Number(candle.close)<=Number(candle.open)?1:0.7);
  return Math.max(0,Math.min(100,Math.round(35+(aligned?25:0)+body*20+rsiQuality*15+candleQuality*5)));
}
function minimumSignalScore(symbol) { const cycle=cycleFor(symbol); return cycle && Number(cycle.gale)>0 ? 50 : 50; }
function prepareProposalBeforeClose(symbol, expectedOpenTime) {
  const c=cycleFor(symbol);if(!canEnterSymbol(symbol)||!c||c.closed||c.activeContractId||c.buyPending||c.buyUncertain||c.proposalPending||c.prefetchedCandidate||robot.awaitingInitialBalance)return;
  const market=robot.markets[symbol];if(!market||!market.live5sCandle||market.live5sCandle.openTime!==expectedOpenTime)return;
  const candle=market.live5sCandle,closeAt=Date.parse(candle.openTime)+5000;
  if(!Number.isFinite(closeAt)||Date.now()>closeAt+100)return;
  const bars=market.m5s.slice(),existing=bars.findIndex(v=>v.openTime===candle.openTime);
  if(existing>=0)bars[existing]=candle;else bars.push(candle);
  bars.sort((a,b)=>Date.parse(a.openTime)-Date.parse(b.openTime));
  const signals=analyzeLatest(bars,market.m5),hasCall=signals.includes('PRÉ-CALL ORIGINAL')||signals.includes('PRÉ-CALL ESTRATÉGICO'),hasPut=signals.includes('PRÉ-PUT ORIGINAL')||signals.includes('PRÉ-PUT ESTRATÉGICO');
  if(hasCall===hasPut)return;
  const direction=hasCall?'CALL':'PUT',score=candidateScore(market,signals,direction,bars);
  const minimumScore=75;
  if(score<minimumScore)return;
  queueCandidate({symbol,direction,signals,score,candleOpenTime:candle.openTime,detectedAt:Date.now(),provisional:true});
}
function queueCandidate(candidate) {
  const c=cycleFor(candidate.symbol);
  if(!canEnterSymbol(candidate.symbol)||!c||c.closed||c.activeContractId||c.buyPending||c.buyUncertain||c.proposalPending||c.prefetchedCandidate)return;
  if(robot.singleEntryMode && robot.singleEntryReservedSymbol && robot.singleEntryReservedSymbol!==candidate.symbol)return;
  const previous=robot.candidateQueue.get(candidate.symbol);
  if(!previous || candidate.score>previous.score)robot.candidateQueue.set(candidate.symbol,candidate);
  if(robot.candidateTimer)return;
  const engineState=currentEngine();
  robot.candidateTimer=setTimeout(()=>{
    if(currentEngine()!==engineState)return;robot.candidateTimer=null;
    const choices=[...robot.candidateQueue.values()].filter(x=>Date.now()-x.detectedAt<12000);robot.candidateQueue.clear();
    if(!robot.running && !robot.stopping)return;
    if(robot.singleEntryMode){choices.sort((a,b)=>b.score-a.score);if(choices.length)scheduleEntry(choices[0]);return;}
    for(const item of choices)scheduleEntry(item);
  },20);
}
function onClosedCandle(symbol,candle) {
  if(!currentRobot())return;
  const market=robot.markets[symbol];if(!market)return;
  const idx=market.m1.findIndex(x=>x.openTime===candle.openTime);if(idx>=0)market.m1[idx]=candle;else market.m1.push(candle);
  market.m1.sort((a,b)=>Date.parse(a.openTime)-Date.parse(b.openTime));market.m1=market.m1.slice(-300);market.m5=buildM5(market.m1);robot.updatedAt=Date.now();
}
function onClosed5sCandle(symbol,candle) {
  if(!currentRobot())return;
  const market=robot.markets[symbol],cycle=cycleFor(symbol);if(!market||!cycle)return;
  const idx=market.m5s.findIndex(x=>x.openTime===candle.openTime);if(idx>=0)market.m5s[idx]=candle;else market.m5s.push(candle);
  market.m5s.sort((a,b)=>Date.parse(a.openTime)-Date.parse(b.openTime));market.m5s=market.m5s.slice(-600);robot.updatedAt=Date.now();
  if(market.m5s.length<22||market.m5.length<22){market.message='Aquecendo análise 5s: '+market.m5s.length+'/22 velas; contexto M5 '+market.m5.length+'/22';return;}
  const signals=analyzeLatest(market.m5s,market.m5);market.lastAnalyzedAt=Date.now();market.analysisCount=(market.analysisCount||0)+1;market.lastSignal=signals;robot.lastSignalBySymbol[symbol]=signals;robot.lastSignal=signals;robot.activeSymbol=symbol;
  const prefetched=cycle.prefetchedCandidate;
  if(prefetched&&prefetched.candleOpenTime===candle.openTime){
    const hasCall=signals.includes('PRÉ-CALL ORIGINAL')||signals.includes('PRÉ-CALL ESTRATÉGICO'),hasPut=signals.includes('PRÉ-PUT ORIGINAL')||signals.includes('PRÉ-PUT ESTRATÉGICO');
    const direction=hasCall===hasPut?null:(hasCall?'CALL':'PUT'),score=direction?candidateScore(market,signals,direction):0;
    if(!canConfirmPreparedEntry(symbol)||cycle.closed||direction!==prefetched.direction||score<75){
      logRobot('Pré-proposta descartada: sinal final mudou ou ficou abaixo de 75/100 em '+ALLOWED_SYMBOLS[symbol]+'. Nenhuma compra enviada.');
      if(cycle.proposalTimeout)clearTimeout(cycle.proposalTimeout);if(cycle.pendingProposalReqId)robot.proposalRequests.delete(cycle.pendingProposalReqId);
      cycle.proposalTimeout=null;cycle.proposalPending=false;cycle.pendingProposalReqId=null;cycle.prefetchedCandidate=null;cycle.prefetchProposal=null;cycle.prefetchConfirmed=false;cycle.entryDeadline=null;cycle.status='scanning';releaseSingleEntryReservation(symbol);return;
    }
    prefetched.confirmed=true;prefetched.score=score;prefetched.signals=signals;cycle.prefetchConfirmed=true;cycle.status='confirmed';
    logRobot('Fechamento 5s confirmou '+direction+' com '+score+'/100 em '+ALLOWED_SYMBOLS[symbol]+'.');
    if(cycle.prefetchProposal)sendPreparedBuy(symbol);else logRobot('Sinal confirmado; aguardando proposta da Deriv.');return;
  }
  if(!canEnterSymbol(symbol)||cycle.closed||cycle.activeContractId||cycle.buyPending||cycle.proposalPending)return;
  const hasCall=signals.includes('PRÉ-CALL ORIGINAL')||signals.includes('PRÉ-CALL ESTRATÉGICO'),hasPut=signals.includes('PRÉ-PUT ORIGINAL')||signals.includes('PRÉ-PUT ESTRATÉGICO');
  if(hasCall!==hasPut){const direction=hasCall?'CALL':'PUT',score=candidateScore(market,signals,direction);queueCandidate({symbol,direction,signals,score,candleOpenTime:candle.openTime,detectedAt:Date.now()});}
}
function sendPreparedBuy(symbol) {
  const c=cycleFor(symbol);if(!canEnterSymbol(symbol)||!c||c.closed||!c.prefetchConfirmed||!c.prefetchProposal||c.buyPending||c.activeContractId)return;
  if(!Number.isFinite(c.entryDeadline)||Date.now()>c.entryDeadline){c.prefetchProposal=null;c.prefetchedCandidate=null;c.prefetchConfirmed=false;c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Proposta antecipada expirou em '+ALLOWED_SYMBOLS[symbol]+'. Nenhuma compra enviada.');return;}
  if(robot.awaitingBalance){if(!c.balanceWaitTimer)c.balanceWaitTimer=setTimeout(()=>{c.balanceWaitTimer=null;sendPreparedBuy(symbol);},40);return;}
  const prepared=c.prefetchProposal;
  if(Date.now()-prepared.receivedAt>1000){
    if((c.prefetchRefreshCount||0)<1){c.prefetchRefreshCount=(c.prefetchRefreshCount||0)+1;c.prefetchProposal=null;logRobot('Cotação antecipada ficou antiga em '+ALLOWED_SYMBOLS[symbol]+'; solicitando atualização.');requestProposal(c.prefetchedCandidate.direction,symbol,c.entryDeadline);}
    else{c.prefetchProposal=null;c.prefetchedCandidate=null;c.prefetchConfirmed=false;c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Cotação da Deriv não ficou recente em '+ALLOWED_SYMBOLS[symbol]+'. Entrada cancelada.');}return;
  }
  const p=prepared.proposal;if(!p?.id||!Number.isFinite(Number(p.ask_price))||Number(p.ask_price)<MIN_STAKE){c.prefetchProposal=null;c.prefetchedCandidate=null;c.prefetchConfirmed=false;c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Proposta antecipada inválida em '+ALLOWED_SYMBOLS[symbol]+'.');return;}
  c.buyPending=true;c.buyUncertain=false;c.status='buy_pending';
  const reqId=++robot.reqId;c.pendingBuyReqId=reqId;robot.buyRequests.set(reqId,symbol);
  try{
    if(!Number.isFinite(c.entryDeadline)||Date.now()>c.entryDeadline){c.buyPending=false;c.pendingBuyReqId=null;robot.buyRequests.delete(reqId);c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Compra bloqueada: janela 5s encerrada em '+ALLOWED_SYMBOLS[symbol]+'.');return;}
    sendUpstream({buy:String(p.id),price:Number(p.ask_price),req_id:reqId});
    const engineState=currentEngine();c.buyTimeout=setTimeout(()=>{
      if(currentEngine()!==engineState||!c.buyPending||c.pendingBuyReqId!==reqId)return;
      c.buyUncertain=true;c.status='buy_uncertain';c.buyTimeout=null;robot.running=false;robot.message='COMPRA SEM CONFIRMAÇÃO — novas entradas bloqueadas. Verifique a Deriv antes de qualquer retomada.';logRobot('Compra sem resposta em '+ALLOWED_SYMBOLS[symbol]+'. Não será repetida automaticamente.');
    },BUY_TIMEOUT_MS);
    logRobot('Sinal final confirmado; enviando compra '+c.prefetchedCandidate.direction+' em '+ALLOWED_SYMBOLS[symbol]+'.');c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;
  }catch(e){c.buyPending=false;c.pendingBuyReqId=null;robot.buyRequests.delete(reqId);c.status='scanning';robot.running=false;robot.message='Falha ao enviar compra; confirme a situação na Deriv.';logRobot(robot.message+' '+e.message);}
}
function removeQueuedMarketHistory(market, ws) {
  for (let i=marketHistoryQueue.length-1;i>=0;i--) {
    const item=marketHistoryQueue[i];
    if(item.market===market && (!ws || item.ws===ws)) marketHistoryQueue.splice(i,1);
  }
  market.historyQueued=false;
}
function enqueueMarketHistory(engineState, robotState, market, ws, symbol) {
  if (!engineState || engineState.robot !== robotState || market.ws !== ws || ws.readyState !== WebSocket.OPEN) return;
  if (market.historyReceived || market.historyQueued || market.historyRequestPending) return;
  if (market.historyRetryTimer) { clearTimeout(market.historyRetryTimer); market.historyRetryTimer=null; }
  market.historyQueued = true;
  marketHistoryQueue.push({engineState, robotState, market, ws, symbol});
  pumpMarketHistoryQueue();
}
function pumpMarketHistoryQueue() {
  if (marketHistoryQueueTimer || !marketHistoryQueue.length) return;
  const wait = Math.max(0, HISTORY_REQUEST_INTERVAL_MS - (Date.now() - lastMarketHistoryRequestAt));
  marketHistoryQueueTimer = setTimeout(() => {
    marketHistoryQueueTimer = null;
    while (marketHistoryQueue.length) {
      const item = marketHistoryQueue.shift();
      const {engineState, robotState, market, ws, symbol} = item;
      if (engineState.robot !== robotState || market.ws !== ws) continue;
      market.historyQueued = false;
      if (ws.readyState !== WebSocket.OPEN || market.historyReceived || market.historyRequestPending) continue;
      const reqId = ++robotState.reqId;
      market.historyReqId = reqId;
      market.historyRequestPending = true;
      market.connectionStatus = 'connected';
      market.message = 'Conectado; aguardando histórico M1 na fila';
      try {
        ws.send(JSON.stringify({ticks_history:symbol,count:300,end:'latest',style:'candles',granularity:60,subscribe:1,req_id:reqId}));
        lastMarketHistoryRequestAt = Date.now();
      } catch (error) {
        market.historyRequestPending = false;
        market.error = String(error?.message || 'Falha ao solicitar histórico M1').slice(0,240);
        market.message = 'Falha ao solicitar histórico; nova tentativa será agendada';
        market.historyRetryCount = (market.historyRetryCount || 0) + 1;
        const delay = Math.min(60000, 5000 * Math.pow(2, Math.min(market.historyRetryCount - 1, 4)));
        market.historyRetryTimer = setTimeout(() => {
          market.historyRetryTimer = null;
          enqueueMarketHistory(engineState, robotState, market, ws, symbol);
        }, delay);
      }
      break;
    }
    if (marketHistoryQueue.length) pumpMarketHistoryQueue();
  }, wait);
}
function retryMarketHistory(engineState, robotState, market, ws, symbol, reason) {
  if(engineState.robot!==robotState || market.ws!==ws || ws.readyState!==WebSocket.OPEN || market.historyReceived) return;
  market.historyRequestPending = false;
  market.historyQueued = false;
  market.historyRetryCount = (market.historyRetryCount || 0) + 1;
  const exhausted = market.historyRetryCount > HISTORY_RETRY_LIMIT;
  const baseDelay = exhausted ? HISTORY_RETRY_COOLDOWN_MS : Math.min(60000, 8000 * Math.pow(2, Math.min(market.historyRetryCount - 1, 3)));
  const delay = baseDelay + Math.floor(Math.random() * 1500);
  market.connectionStatus = 'error';
  market.error = String(reason || 'Falha ao recuperar histórico M1').slice(0,240);
  market.message = exhausted ? 'Recuperação em pausa para evitar tentativas contínuas; nova verificação em ' + Math.ceil(delay / 1000) + 's' : 'Histórico M1 não recebido; tentativa ' + market.historyRetryCount + '/' + HISTORY_RETRY_LIMIT + ' em ' + Math.ceil(delay / 1000) + 's';
  logRobot(ALLOWED_SYMBOLS[symbol] + ': ' + market.message + '. Os demais ativos continuam independentes.');
  if (market.historyRetryTimer) clearTimeout(market.historyRetryTimer);
  market.historyRetryTimer = setTimeout(() => {
    market.historyRetryTimer = null;
    if(engineState.robot!==robotState || market.ws!==ws || ws.readyState!==WebSocket.OPEN || market.historyReceived) return;
    if(exhausted) market.historyRetryCount=0;
    enqueueMarketHistory(engineState, robotState, market, ws, symbol);
  }, delay);
}
function processMarketTick(symbol,tick) {
  const market=robot?.markets?.[symbol];if(!market||!tick)return;
  const epoch=Number(tick.epoch),quote=Number(tick.quote);
  if(!Number.isFinite(epoch)||!Number.isFinite(quote))return;
  const bucket=Math.floor(epoch/5)*5,openTime=new Date(bucket*1000).toISOString();
  market.lastTickAt=Date.now();market.lastTickQuote=quote;market.connectionStatus='connected';market.message='Recebendo ticks para candles de 5 segundos';
  if(!market.live5sCandle){market.live5sCandle={bucket,openTime,open:quote,high:quote,low:quote,close:quote};}
  else if(bucket<market.live5sCandle.bucket)return;
  else if(bucket>market.live5sCandle.bucket){
    const completed=market.live5sCandle;
    onClosed5sCandle(symbol,{openTime:completed.openTime,open:completed.open,high:completed.high,low:completed.low,close:completed.close});
    market.live5sCandle={bucket,openTime,open:quote,high:quote,low:quote,close:quote};market.prefetchScheduledFor=null;
  }else{
    market.live5sCandle.high=Math.max(market.live5sCandle.high,quote);
    market.live5sCandle.low=Math.min(market.live5sCandle.low,quote);
    market.live5sCandle.close=quote;
  }
  const live=market.live5sCandle;
  if(live && !market.prefetchTimer && market.prefetchScheduledFor!==live.bucket){
    market.prefetchScheduledFor=live.bucket;
    const expectedOpenTime=live.openTime,closeAt=(live.bucket+5)*1000,delay=Math.max(0,closeAt-Date.now()-200);
    market.prefetchTimer=setTimeout(()=>{
      market.prefetchTimer=null;
      if(robot?.markets?.[symbol]!==market||market.live5sCandle?.openTime!==expectedOpenTime)return;
      prepareProposalBeforeClose(symbol,expectedOpenTime);
    },delay);
  }
  robot.updatedAt=Date.now();
}
function connectMarket(symbol) {
  const engineState=currentEngine();
  const robotState=currentRobot();
  if(!engineState||!robotState||!robotState.markets[symbol])return;
  const market=robotState.markets[symbol];
  if(market.reconnectTimer){clearTimeout(market.reconnectTimer);market.reconnectTimer=null;}
  if(market.historyRetryTimer){clearTimeout(market.historyRetryTimer);market.historyRetryTimer=null;}
  removeQueuedMarketHistory(market);
  // Cada WebSocket novo precisa solicitar seu próprio histórico, sem descartar as velas já guardadas.
  market.historyReceived=false;market.historyRequestPending=false;market.historyQueued=false;market.historyReqId=null;market.historyReceivedAt=null;market.lastCandleAt=null;market.live5sCandle=null;market.prefetchScheduledFor=null;market.tickReqId=null;market.tickSubscriptionError=null;
  const ws=new WebSocket(PUBLIC_WS_URL);market.ws=ws;market.connectionStatus='connecting';market.error=null;market.message='Conectando';
  ws.on('open',()=>{
    if(engineState.robot!==robotState||market.ws!==ws)return;
    market.connectionStatus='connected';market.connectedAt=Date.now();market.message='Conectado; solicitando ticks 5s e histórico M1/M5';
    try{market.tickReqId=++robot.reqId;ws.send(JSON.stringify({ticks:symbol,subscribe:1,req_id:market.tickReqId}));}catch(error){market.error='Falha ao assinar ticks: '+String(error.message||error);}
    enqueueMarketHistory(engineState,robotState,market,ws,symbol);
    market.publicPing=setInterval(()=>{if(ws.readyState===WebSocket.OPEN){try{ws.send(JSON.stringify({ping:1}));}catch(_){}}},UPSTREAM_PING_INTERVAL_MS);
    if(market.watchdogTimer)clearInterval(market.watchdogTimer);
    market.watchdogTimer=setInterval(()=>{
      if(engineState.robot!==robotState||market.ws!==ws||ws.readyState!==WebSocket.OPEN||!canScanSymbol(symbol))return;
      // Se o histórico inicial ainda não chegou, a rotina de retry cuida disso; não reiniciar o socket em loop.
      if(!market.historyReceived)return;
      const reference=market.lastTickAt||market.historyReceivedAt||market.connectedAt;
      if(market.tickSubscriptionError)return;
      if(!reference||Date.now()-reference<=30000)return;
      market.connectionStatus='error';
      market.error='Sem ticks de mercado há '+Math.floor((Date.now()-reference)/1000)+' segundos; reconectando este ativo.';
      market.message='Feed de ticks parado; reiniciando conexão individual';
      logRobot('Feed de ticks sem atualização em '+ALLOWED_SYMBOLS[symbol]+'. Reconectando somente este ativo; entrada única preservada.');
      try{ws.close();}catch(_){try{market.ws=null;connectMarket(symbol);}catch(__){}}
    },MARKET_WATCHDOG_INTERVAL_MS);
  });
  ws.on('message',raw=>{
    if(engineState.robot!==robotState||market.ws!==ws)return;
    let msg;try{msg=JSON.parse(raw.toString());}catch(_){return;}
    market.lastMessageAt=Date.now();
    if(msg.error){
      const errorText=String(msg.error.message||'Erro Deriv').slice(0,240);
      const errorCode=String(msg.error.code||'');
      if(Number(msg.req_id)===Number(market.tickReqId)){market.tickSubscriptionError=errorText;market.connectionStatus='error';market.error='Assinatura de ticks recusada: '+errorText;market.message='Este ativo não está fornecendo ticks para análise de 5s';logRobot(ALLOWED_SYMBOLS[symbol]+': assinatura de ticks recusada; nenhuma operação será enviada neste ativo.');return;}
      if(!market.historyReceived){
        retryMarketHistory(engineState,robotState,market,ws,symbol,errorText+' '+errorCode);
        return;
      }
      market.historyRequestPending=false;market.connectionStatus='error';market.error=errorText;market.message='Erro: '+market.error;robotState.message=ALLOWED_SYMBOLS[symbol]+': '+market.message;return;
    }
    if(msg.msg_type==='tick'&&msg.tick){processMarketTick(symbol,msg.tick);return;}
    const arr=Array.isArray(msg.candles)?msg.candles:(Array.isArray(msg.history?.candles)?msg.history.candles:null);
    if(arr){
      const recovered=arr.map(candleFromDeriv).filter(v=>v&&Date.parse(v.openTime)+60000<=Date.now()).slice(-300);
      if(!recovered.length){retryMarketHistory(engineState,robotState,market,ws,symbol,'Deriv respondeu sem velas M1 válidas');return;}
      if(market.historyRetryTimer)clearTimeout(market.historyRetryTimer);market.historyRetryTimer=null;market.historyRequestPending=false;market.historyRetryCount=0;
      market.m1=recovered;market.m5=buildM5(market.m1);market.lastClosedTime=market.m1.at(-1)?.openTime||null;market.historyReceived=true;market.historyReceivedAt=Date.now();market.error=null;market.message='Histórico M1 recebido ('+market.m1.length+' velas)';robotState.updatedAt=Date.now();
    }
    if(msg.msg_type==='ohlc'&&msg.ohlc){const current=candleFromDeriv(msg.ohlc);if(!current)return;
      if(market.liveCandle&&Date.parse(current.openTime)>Date.parse(market.liveCandle.openTime)){
        if(market.lastClosedTime!==market.liveCandle.openTime){market.lastClosedTime=market.liveCandle.openTime;onClosedCandle(symbol,market.liveCandle);}
      }
      const changedCandle=!market.liveCandle||market.liveCandle.openTime!==current.openTime;
      market.liveCandle=current;market.lastCandleAt=Date.now();market.lastCandleOpenTime=current.openTime;market.connectionStatus='connected';market.error=null;market.message='Recebendo velas M1';robot.updatedAt=Date.now();
      if(changedCandle && market.m5s.length<22)market.message='Recebendo contexto M1/M5 e aquecendo velas 5s ('+market.m5s.length+'/22)';
    }
  });
  ws.on('close',()=>{
    if(engineState.robot!==robotState||market.ws!==ws)return;
    if(market.prefetchTimer)clearTimeout(market.prefetchTimer);market.prefetchTimer=null;
    if(market.publicPing)clearInterval(market.publicPing);market.publicPing=null;
    if(market.watchdogTimer)clearInterval(market.watchdogTimer);market.watchdogTimer=null;
    if(market.historyRetryTimer)clearTimeout(market.historyRetryTimer);market.historyRetryTimer=null;
    market.historyRequestPending=false;removeQueuedMarketHistory(market,ws);market.connectionStatus='disconnected';
    if(!market.error)market.message='Desconectado';
    if(canScanSymbol(symbol)&&!market.reconnectTimer){
      market.reconnectTimer=setTimeout(()=>{
        market.reconnectTimer=null;
        if(engineState.robot===robotState&&canScanSymbol(symbol)&&robotState.markets[symbol]===market){
          engineContext.run(engineState,()=>connectMarket(symbol));
        }
      },5000);
    }
  });
  ws.on('error',err=>{if(engineState.robot!==robotState||market.ws!==ws)return;market.connectionStatus='error';market.error=String(err?.message||'Falha no WebSocket').slice(0,240);market.message='Erro de conexão';try{ws.close();}catch(_){}});
}
function scheduleTradeReconnect(reason) {
  if (!currentRobot() || !robot.reconnectEnabled || robot.reconnectTimer || robot.manualStop) return;
  const wasRunning = robot.running || robot.reconnectWasRunning || robot.stopping;
  if (!wasRunning && !hasUnsettledTrades()) return;
  robot.reconnectWasRunning = wasRunning;
  robot.running = false;
  robot.reconnecting = true;
  // Propostas antigas não podem ser usadas depois de uma troca de WebSocket.
  for (const c of Object.values(robot.cycles || {})) {
    if (c.proposalTimeout) clearTimeout(c.proposalTimeout);
    c.proposalTimeout = null;
    c.proposalPending = false;
    c.pendingProposalReqId = null;
    c.prefetchedCandidate = null;
    c.prefetchProposal = null;
    c.prefetchConfirmed = false;
    c.entryDeadline = null;
    if (c.status === 'preparing' || c.status === 'proposal_ready' || c.status === 'confirmed') c.status = 'scanning';
  }
  robot.proposalRequests = new Map();
  robot.message = 'CONEXÃO PERDIDA — tentando reconectar à Deriv...';
  const attempt = Number(robot.reconnectAttempts || 0) + 1;
  robot.reconnectAttempts = attempt;
  const delay = Math.min(30000, 2000 * Math.pow(2, Math.min(attempt - 1, 4)));
  logRobot((reason || 'Canal de negociação desconectado.') + ' Nova tentativa em ' + Math.round(delay / 1000) + 's (tentativa ' + attempt + ').');
  robot.reconnectTimer = setTimeout(() => {
    if (!currentRobot() || robot.manualStop || !robot.reconnecting) return;
    robot.reconnectTimer = null;
    void connectTrade(true).catch(error => {
      if (!currentRobot()) return;
      robot.tradeWs = null;
      robot.message = 'Falha na reconexão da Deriv; nova tentativa automática.';
      logRobot(robot.message + ' ' + String(error?.message || error).slice(0, 180));
      scheduleTradeReconnect('Reconexão não concluída.');
    });
  }, delay);
}
async function connectTrade(isReconnect = false) {
  const engineState=currentRobot();
  if (!engineState) return;
  const url=await getWsUrl(robot.account.id, robot.mode, robot.ownerUserId); if(currentRobot()!==engineState)return;
  const ws=new WebSocket(url); robot.tradeWs=ws;
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(new Error('Tempo esgotado conectando ao canal '+robot.mode+'.')),15000);
    ws.once('open',()=>{clearTimeout(timer);resolve();}); ws.once('error',e=>{clearTimeout(timer);reject(e);});
  });
  if(currentRobot()!==engineState||robot.tradeWs!==ws){try{ws.close();}catch(_){}return;}
  robot.tradePing=setInterval(()=>{if(ws.readyState===WebSocket.OPEN){try{ws.send(JSON.stringify({ping:1}));}catch(_){}}},UPSTREAM_PING_INTERVAL_MS);
  ws.on('message',raw=>{if(currentRobot()!==engineState||robot.tradeWs!==ws)return;let msg;try{msg=JSON.parse(raw.toString());}catch(_){return;}void handleTradeMessage(msg).catch(error=>{if(currentRobot()===engineState){robot.running=false;robot.message='Falha ao processar resposta da Deriv. Motor pausado.';logRobot(robot.message+' '+error.message);cleanupRobot();}});});
  ws.on('close',()=>{
    if(currentRobot()!==engineState||robot.tradeWs!==ws)return;
    clearInterval(robot.tradePing);robot.tradePing=null;robot.tradeWs=null;
    if(robot.manualStop)return;
    scheduleTradeReconnect('Canal '+robot.mode+' desconectado.');
  });
  ws.on('error',err=>{if(currentRobot()!==engineState||robot.tradeWs!==ws)return;logRobot('Erro no canal de negociação: '+String(err?.message||'WebSocket').slice(0,160));try{ws.close();}catch(_){}});
  ws.send(JSON.stringify({balance:1,subscribe:1,req_id:++robot.reqId}));
  robot.contractInfoRequests=new Map();
  robot.contractAvailability={};
  for(const symbol of robot.symbols||[]){const infoReqId=++robot.reqId;robot.contractInfoRequests.set(infoReqId,symbol);ws.send(JSON.stringify({contracts_for:symbol,req_id:infoReqId}));}
  logRobot('Consultando contratos e menor duração permitida pela Deriv nos '+(robot.symbols||[]).length+' ativos antes de enviar propostas.');
  if(isReconnect){
    for(const c of Object.values(robot.cycles||{})) if(c.activeContractId){
      try{ws.send(JSON.stringify({proposal_open_contract:1,contract_id:c.activeContractId,subscribe:1,req_id:++robot.reqId}));}
      catch(error){logRobot('Não foi possível reassinar acompanhamento do contrato #'+c.activeContractId+'.');}
    }
    logRobot('Canal '+robot.mode+' reconectado. Conferindo saldo e operações antes de retomar.');
  }
}
async function handleTradeMessage(msg) {
  if(!currentRobot())return;
  const rid=Number(msg.req_id);
  if(msg.error){
    const infoSymbol=robot.contractInfoRequests?.get(rid);
    if(infoSymbol){robot.contractInfoRequests.delete(rid);robot.contractAvailability[infoSymbol]={};logRobot('Não foi possível consultar contratos em '+ALLOWED_SYMBOLS[infoSymbol]+': '+(msg.error.message||'indisponível')+'. Ativo ficará fora da busca.');return;}
    const proposalSymbol=robot.proposalRequests.get(rid),buySymbol=robot.buyRequests.get(rid);
    if(proposalSymbol){const c=cycleFor(proposalSymbol);robot.proposalRequests.delete(rid);if(c){if(c.proposalTimeout)clearTimeout(c.proposalTimeout);c.proposalTimeout=null;c.proposalPending=false;c.pendingProposalReqId=null;c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(proposalSymbol);}logRobot('Deriv recusou proposta em '+ALLOWED_SYMBOLS[proposalSymbol]+': '+(msg.error.message||'erro desconhecido'));if(robot.stopping)finishGracefulStopIfDone();else if(!robot.running&&!hasUnsettledTrades())cleanupRobot();return;}
    if(buySymbol){const c=cycleFor(buySymbol);robot.buyRequests.delete(rid);if(c){if(c.buyTimeout)clearTimeout(c.buyTimeout);c.buyTimeout=null;c.buyPending=false;c.buyUncertain=false;c.pendingBuyReqId=null;c.status='scanning';c.entryDeadline=null;releaseSingleEntryReservation(buySymbol);}logRobot('Deriv recusou compra em '+ALLOWED_SYMBOLS[buySymbol]+': '+(msg.error.message||'erro desconhecido'));if(robot.stopping)finishGracefulStopIfDone();else if(!robot.running&&!hasUnsettledTrades())cleanupRobot();return;}
    logRobot('Deriv retornou erro: '+(msg.error.message||'erro desconhecido'));robot.running=false;robot.message='Robô pausado após erro da Deriv';if(!hasUnsettledTrades())cleanupRobot();return;
  }
  if(msg.msg_type==='contracts_for'&&msg.contracts_for){
    const symbol=robot.contractInfoRequests?.get(rid);if(!symbol)return;robot.contractInfoRequests.delete(rid);
    const available=Array.isArray(msg.contracts_for.available)?msg.contracts_for.available:[];
    const call=minimumAvailableDuration(available,'CALL'),put=minimumAvailableDuration(available,'PUT');
    robot.contractAvailability[symbol]={};if(call)robot.contractAvailability[symbol].CALL=call;if(put)robot.contractAvailability[symbol].PUT=put;
    const summary=[call?'CALL '+call.label:null,put?'PUT '+put.label:null].filter(Boolean).join(' / ');
    logRobot('Disponibilidade '+ALLOWED_SYMBOLS[symbol]+': '+(summary||'sem CALL/PUT temporal disponível')+'.');robot.updatedAt=Date.now();return;
  }
  if(msg.msg_type==='balance'&&msg.balance){
    const bal=Number(msg.balance.balance);if(!Number.isFinite(bal)){stopRobot('Saldo '+robot.mode+' inválido recebido.',false);return;}robot.balance=bal;
    if(robot.reconnecting){
      robot.reconnecting=false;robot.reconnectAttempts=0;robot.reconnectWasRunning=false;
      const uncertain=Object.values(robot.cycles||{}).some(c=>c.buyUncertain||c.buyPending);
      if(hasUnsettledTrades()||uncertain){
        robot.running=false;robot.message='CONEXÃO RESTABELECIDA — aguardando confirmação das operações abertas; novas entradas bloqueadas.';
        logRobot('Conexão restabelecida e saldo confirmado. Existem operações pendentes/indeterminadas; o robô NÃO retomará novas entradas automaticamente.');
      }else if(robot.stopping){
        robot.running=false;robot.message='PARADA SOLICITADA — conexão restabelecida; somente sequências de Gale pendentes serão concluídas.';
        logRobot('Saldo '+robot.mode+' reconfirmado: US$ '+bal.toFixed(2)+'. A parada solicitada continua ativa; novas sequências permanecem bloqueadas.');
        for(const [symbol,c] of Object.entries(robot.cycles||{})) if(cycleCanContinueAfterStop(c) && !robot.markets[symbol]?.ws) connectMarket(symbol);
        finishGracefulStopIfDone();
      }else{
        robot.running=!robot.entryConsumed;robot.message=robot.entryConsumed?'ENTRADA ÚNICA JÁ ENVIADA — aguardando liquidação.':'BUSCA ATIVA — conexão Deriv restabelecida.';
        logRobot('Saldo '+robot.mode+' reconfirmado: US$ '+bal.toFixed(2)+'. Conexão restabelecida; estado de entrada única preservado.');
      }
    }
    if(robot.awaitingInitialBalance){robot.awaitingInitialBalance=false;robot.initialBalance=bal;robot.running=true;robot.message='BUSCA ATIVA — análise a cada 5 segundos; contrato na menor duração disponível pela Deriv; uma entrada por clique.';logRobot('Saldo inicial '+robot.mode+' registrado: US$ '+bal.toFixed(2)+'. Busca iniciada; análise 5s e duração mínima da Deriv por ativo; uma única operação será permitida nesta rodada.');}
    if(robot.awaitingBalance){robot.awaitingBalance=false;const cfg=robot.config;
      if(cfg.stopWinAtivo&&bal>=robot.initialBalance+cfg.stopWin){stopRobot('Stop Win opcional atingido.',true);return;}
      if(cfg.stopLossAtivo&&bal<=robot.initialBalance-cfg.stopLoss){stopRobot('Stop Loss opcional atingido.',true);return;}
    }
    robot.updatedAt=Date.now();return;
  }
  if(msg.msg_type==='proposal'&&msg.proposal){
    const symbol=robot.proposalRequests.get(rid);if(!symbol)return;robot.proposalRequests.delete(rid);const c=cycleFor(symbol);if(!c||!c.proposalPending||c.pendingProposalReqId!==rid)return;
    if(c.proposalTimeout)clearTimeout(c.proposalTimeout);c.proposalTimeout=null;c.proposalPending=false;c.pendingProposalReqId=null;
    if(!canEnterSymbol(symbol)||c.closed){c.entryDeadline=null;c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.status=c.closed?'closed':'stopped';releaseSingleEntryReservation(symbol);logRobot('Proposta recebida após parada em '+ALLOWED_SYMBOLS[symbol]+'; descartada sem compra porque este ciclo não está autorizado a continuar.');if(robot.stopping)finishGracefulStopIfDone();else if(!robot.running&&!hasUnsettledTrades())cleanupRobot();return;}
    if(!Number.isFinite(c.entryDeadline)||Date.now()>c.entryDeadline){c.entryDeadline=null;c.prefetchedCandidate=null;c.prefetchProposal=null;c.prefetchConfirmed=false;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Proposta recebida fora da janela de 5s em '+ALLOWED_SYMBOLS[symbol]+'; descartada.');return;}
    const p=msg.proposal;if(!p.id||!Number.isFinite(Number(p.ask_price))||Number(p.ask_price)<MIN_STAKE){c.status='scanning';c.entryDeadline=null;releaseSingleEntryReservation(symbol);logRobot('Proposta inválida em '+ALLOWED_SYMBOLS[symbol]+'.');return;}
    if(!c.prefetchedCandidate){c.entryDeadline=null;c.status='scanning';releaseSingleEntryReservation(symbol);logRobot('Proposta recebida sem pré-sinal ativo em '+ALLOWED_SYMBOLS[symbol]+'.');return;}
    c.prefetchProposal={proposal:p,receivedAt:Date.now()};c.status=c.prefetchConfirmed?'confirmed':'proposal_ready';logRobot('Proposta '+c.prefetchedCandidate.direction+' recebida antecipadamente em '+ALLOWED_SYMBOLS[symbol]+'; aguardando confirmação final.');if(c.prefetchConfirmed)sendPreparedBuy(symbol);return;
  }
  if(msg.msg_type==='buy'&&msg.buy){
    const symbol=robot.buyRequests.get(rid);if(!symbol)return;robot.buyRequests.delete(rid);const c=cycleFor(symbol);if(!c||!c.buyPending||c.pendingBuyReqId!==rid)return;
    if(c.buyTimeout)clearTimeout(c.buyTimeout);c.buyTimeout=null;c.buyPending=false;c.buyUncertain=false;c.pendingBuyReqId=null;
    const id=Number(msg.buy.contract_id);if(!Number.isSafeInteger(id)||id<=0){c.buyUncertain=true;c.status='buy_uncertain';robot.entryConsumed=true;robot.running=false;robot.message='Compra sem identificador válido. Motor pausado para segurança.';logRobot(robot.message+' Ativo: '+ALLOWED_SYMBOLS[symbol]);return;}
    c.activeContractId=id;c.status='active';c.entryDeadline=null;robot.contractOwners.set(id,symbol);robot.operations++;if(robot.singleEntryMode){robot.entryConsumed=true;robot.running=false;robot.message='ÚNICA ENTRADA ABERTA — aguardando WIN/LOSS; novas entradas bloqueadas.';}logRobot('ORDEM '+robot.mode+' ABERTA: '+c.lastDirection+' | '+ALLOWED_SYMBOLS[symbol]+' | contrato #'+id+' | stake US$ '+cycleStake(symbol).toFixed(2)+'.');sendUpstream({proposal_open_contract:1,contract_id:id,subscribe:1,req_id:++robot.reqId});return;
  }
  if(msg.msg_type==='proposal_open_contract'&&msg.proposal_open_contract){
    const contract=msg.proposal_open_contract,status=String(contract.status||'').toLowerCase(),id=Number(contract.contract_id);
    if(!(contract.is_sold||['sold','won','lost'].includes(status)))return;
    const symbol=robot.contractOwners.get(id);if(!symbol)return;robot.contractOwners.delete(id);const c=cycleFor(symbol);if(!c||c.activeContractId!==id)return;c.activeContractId=null;
    const profit=Number(contract.profit||0);if(!Number.isFinite(profit)){c.status='error';c.closed=true;stopRobot('Resultado do contrato inválido.',true);return;}
    robot.profit=Number((robot.profit+profit).toFixed(2));
    try{const settlementDay=saoPauloDayKey();const updated=await addDailyProfit(robot.ownerUserId,robot.mode,profit,settlementDay);if(settlementDay!==robot.dailyDay){robot.dailyDay=settlementDay;robot.dailyProfit=updated;}else{robot.dailyProfit=Math.max(Number(robot.dailyProfit||0),updated);}}
    catch(error){robot.running=false;robot.message='Resultado fechado, mas não foi possível registrar a meta diária. Motor pausado por segurança.';logRobot(robot.message+' '+error.message);stopRobot(robot.message,true);return;}
    c.lastResult=profit;
    if(robot.singleEntryMode){
      c.gale=0;c.closed=true;c.status=profit>0?'won':profit<0?'lost':'flat';
      const resultLabel=profit>0?'WIN':profit<0?'LOSS':'EMPATE/RESULTADO ZERO';
      logRobot(resultLabel+' — entrada única concluída em '+ALLOWED_SYMBOLS[symbol]+': '+(profit>=0?'+':'')+'US$ '+profit.toFixed(2)+'. Gales desativados. Aguardando novo clique.');
      robot.running=false;robot.stopping=false;robot.manualStop=true;robot.message='ENTRADA ÚNICA CONCLUÍDA — '+resultLabel+'. Aperte INICIAR UMA ENTRADA para operar novamente.';
      if(robot.dailyProfit>=robot.config.meta)robot.dailyTargetReached=true;
      cleanupRobot();return;
    }
    if(profit>0){c.gale=0;c.closed=!!robot.stopping;c.status='won';logRobot('WIN '+ALLOWED_SYMBOLS[symbol]+': +US$ '+profit.toFixed(2)+'. '+(robot.stopping?'Sequência concluída; este ativo não fará novas entradas.':'Ciclo concluído; novo ciclo independente liberado neste ativo.'));if(!robot.stopping){c.closed=false;c.status='scanning';}}
    else if(profit<0){
      logRobot('LOSS '+ALLOWED_SYMBOLS[symbol]+': US$ '+profit.toFixed(2)+'. Gale somente neste ativo.');
      if(c.gale>=robot.config.maxGales){if(robot.stopping){c.closed=true;c.status='lost_limit';logRobot('Último Gale LOSS em '+ALLOWED_SYMBOLS[symbol]+'. Sequência concluída e ativo parado.');}else{c.gale=0;c.closed=false;c.status='scanning';logRobot('Limite de Gales atingido em '+ALLOWED_SYMBOLS[symbol]+'. Ciclo concluído; novo ciclo independente liberado.');}}
      else{c.gale++;c.status='scanning';c.pendingEntry=null;logRobot('Próxima stake de '+ALLOWED_SYMBOLS[symbol]+': US$ '+cycleStake(symbol).toFixed(2)+' ('+c.gale+'º Gale). Aguardando novo sinal deste ativo.');}
    }else if(robot.stopping){c.closed=true;c.status='stopped';logRobot('Resultado zero em '+ALLOWED_SYMBOLS[symbol]+'. Sequência encerrada durante a parada; nenhum Gale será iniciado.');}else{c.status='scanning';logRobot('Resultado zero em '+ALLOWED_SYMBOLS[symbol]+'. Ciclo mantido na mesma etapa; aguardando novo sinal.');}
    if(robot.dailyProfit>=robot.config.meta){robot.dailyTargetReached=true;stopRobot('Meta diária líquida atingida. Resultado do dia: US$ '+robot.dailyProfit.toFixed(2)+' / meta US$ '+robot.config.meta.toFixed(2)+'.',true);return;}
    robot.awaitingBalance=true;sendUpstream({balance:1,subscribe:1,req_id:++robot.reqId});
    if(robot.stopping){finishGracefulStopIfDone();}else if(!robot.running&&!hasUnsettledTrades())cleanupRobot();return;
  }
}
async function startRobot(config, mode = 'DEMO', realConfirmation = '', symbols = DEFAULT_SYMBOLS, ownerUserId = null) {
  if (isRobotStarting() || robot?.running || Object.values(robot?.cycles||{}).some(c=>c.activeContractId||c.buyPending||c.buyUncertain||c.proposalPending) || robot?.tradeWs || Object.keys(robot?.markets||{}).length) throw new Error('Já existe um motor, conexão, compra ou contrato ativo no servidor.');
  if(!Array.isArray(symbols))symbols=[symbols];
  symbols=[...new Set(symbols)];
  if(!symbols.length||symbols.length>Object.keys(ALLOWED_SYMBOLS).length||symbols.some(x=>!Object.prototype.hasOwnProperty.call(ALLOWED_SYMBOLS,x)))throw new Error('Lista de ativos inválida.');
  const symbol=symbols[0];
  if (!currentEngine() || Number(ownerUserId) !== Number(currentEngine().userId)) throw new Error('Usuário do motor não corresponde à sessão autenticada.');
  const activeCount=[...engines.values()].filter(engineIsBusy).length;
  if (!currentEngine().robot?.running && !currentEngine().starting && activeCount >= MAX_CONCURRENT_ENGINES) throw new Error('Limite de motores simultâneos atingido. Tente novamente mais tarde.');
  const selectedMode = normalizeMode(mode);
  if (selectedMode === 'REAL' && !ALLOW_REAL_TRADING) throw new Error('Operações REAL estão bloqueadas nesta versão candidata. Use DEMO para validação.');
  if (selectedMode === 'REAL' && realConfirmation !== 'OPERAR REAL') throw new Error('Confirmação REAL inválida. Digite OPERAR REAL no painel.');
  if (!validConfig(config)) throw new Error('Configuração inválida. Informe stake mínima US$ 0,35 e meta diária maior que zero.');
  const dailyDay=saoPauloDayKey();
  const dailyProfit=await readDailyProfit(ownerUserId, selectedMode, dailyDay);
  if(dailyProfit >= Number(config.meta)) throw new Error('Meta diária já atingida nesta conta '+selectedMode+'. Resultado do dia: US$ '+dailyProfit.toFixed(2)+'. O motor não será iniciado novamente hoje.');
  setRobotStarting(true);
  try {
    const account=await getAccount(selectedMode, ownerUserId);
    if (account.accountType !== selectedMode.toLowerCase()) throw new Error('Tipo de conta divergente. Nenhuma operação foi iniciada.');
    setCurrentRobot({ ownerUserId, mode:selectedMode, symbol, symbols, activeSymbol:symbol, singleEntryMode:true, entryConsumed:false, singleEntryReservedSymbol:null, running:false, stopping:false, manualStop:false, reconnecting:false, reconnectAttempts:0, reconnectWasRunning:false, reconnectEnabled:true, message:'Conectando '+symbols.length+' ativos: contexto M1/M5, análise a cada 5 segundos e consulta da menor duração de contrato permitida pela Deriv na conta '+selectedMode+'...', account, config:{inicial:Number(config.inicial),meta:Number(config.meta),multiplicador:1,maxGales:0,stopWinAtivo:config.stopWinAtivo===true,stopWin:Number(config.stopWin)||0,stopLossAtivo:config.stopLossAtivo===true,stopLoss:Number(config.stopLoss)||0}, dailyProfit, dailyDay, dailyTargetReached:false,
      marketWs:null,tradeWs:null,tradePing:null,reconnectTimer:null,reconnectAttempts:0,reconnectEnabled:true,reconnecting:false,reconnectWasRunning:false,manualStop:false,candidateTimer:null,candidateQueue:new Map(),cycles:Object.fromEntries(symbols.map(x=>[x,{symbol:x,gale:0,status:'scanning',closed:false,activeContractId:null,buyPending:false,buyUncertain:false,proposalPending:false,pendingProposalReqId:null,pendingBuyReqId:null,proposalTimeout:null,buyTimeout:null,entryDeadline:null,prefetchedCandidate:null,prefetchProposal:null,prefetchConfirmed:false,prefetchRefreshCount:0,balanceWaitTimer:null,pendingEntry:null,lastDirection:null,lastResult:null}])),proposalRequests:new Map(),buyRequests:new Map(),contractOwners:new Map(),contractInfoRequests:new Map(),contractAvailability:{},markets:Object.fromEntries(symbols.map(x=>[x,{prefetchTimer:null,ws:null,publicPing:null,m1:[],m5:[],m5s:[],liveCandle:null,live5sCandle:null,lastTickAt:null,lastTickQuote:null,lastClosedTime:null,lastSignalCandle:null,lastSignal:[],message:'Conectando',connectionStatus:'connecting',connectedAt:null,lastMessageAt:null,lastCandleAt:null,lastCandleOpenTime:null,lastAnalyzedAt:null,analysisCount:0,historyReceived:false,historyQueued:false,historyRequestPending:false,historyReqId:null,historyRetryCount:0,historyRetryTimer:null,watchdogTimer:null,reconnectTimer:null,historyReceivedAt:null,error:null}])),lastSignalBySymbol:{},lastSignal:[],direction:null,lastDirection:null,lastTradeSymbol:null,reqId:1000,operations:0,profit:0,balance:null,initialBalance:null,awaitingInitialBalance:true,awaitingBalance:false,history:[],updatedAt:Date.now() });
    await connectTrade(); for(const asset of symbols)connectMarket(asset);
    return statusSnapshot();
  } catch(e) { if(currentRobot())cleanupRobot(); setCurrentRobot(null); throw e; }
  finally { setRobotStarting(false); }
}


const server=http.createServer(async(req,res)=>{
  const origin=req.headers.origin;
  if(req.method==='OPTIONS'){
    if(!originAllowed(origin))return json(res,403,{ok:false,error:'Origem não autorizada.'});
    res.writeHead(204,{'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type,Authorization','Access-Control-Max-Age':'600','Vary':'Origin'});return res.end();
  }
  if(origin&&originAllowed(origin)){res.setHeader('Access-Control-Allow-Origin',origin);res.setHeader('Vary','Origin');}
  const url=new URL(req.url,'http://localhost');
  if (req.method==='GET' && url.pathname==='/oauth/deriv/callback') {
    try {
      if (url.searchParams.get('error')) throw new Error(url.searchParams.get('error_description') || 'A autorização foi cancelada na Deriv.');
      await finishDerivOAuth(url.searchParams.get('code'), url.searchParams.get('state'));
      res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});return res.end(oauthResultPage(true,'Autorização salva com proteção no servidor.'));
    } catch(e) { res.writeHead(400,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});return res.end(oauthResultPage(false,e.message)); }
  }
  if(req.method==='GET'&&url.pathname==='/health')return json(res,200,{status:'online',project:'Exnova Robo V18.3.2',version:'18.3.2-consolidated-candidate',mode:'OAUTH-PER-USER',oauthConfigured:!!(DERIV_OAUTH_CLIENT_ID&&DERIV_OAUTH_REDIRECT_URI&&TOKEN_ENCRYPTION_KEY),trading:'mode-select',availableModes:{demo:true,real:true},engine:'server-side-per-user',multiUserEngines:true,activeEngines:[...engines.values()].filter(engineIsBusy).length,maxConcurrentEngines:MAX_CONCURRENT_ENGINES,robot:false,database:databaseReady?'connected':(db?'connecting_or_error':'not_configured'),auth:'v1'});
  if(url.pathname==='/api/auth/register' || url.pathname==='/api/auth/login') {
    if(req.method!=='POST')return json(res,405,{ok:false,error:'Método não permitido.'});
    if(!originAllowed(origin))return json(res,403,{ok:false,error:'Origem não autorizada.'});
    if(!rateAllowed(req))return json(res,429,{ok:false,error:'Limite de tentativas excedido.'});
    try { const body=await readBody(req); const result=url.pathname.endsWith('register')?await registerUser(body):await loginUser(body); return json(res,200,{ok:true,...result}); }
    catch(e){return json(res,400,{ok:false,error:e.message||'Não foi possível autenticar.'});}
  }
  if(url.pathname==='/api/auth/me') {
    if(req.method!=='GET')return json(res,405,{ok:false,error:'Método não permitido.'});
    const u=await authUser(req).catch(()=>null); if(!u)return json(res,401,{ok:false,error:'Sessão inválida ou expirada.'}); return json(res,200,{ok:true,user:safeUser(u)});
  }
  if(url.pathname==='/api/auth/logout') {
    if(req.method!=='POST')return json(res,405,{ok:false,error:'Método não permitido.'});
    if(!originAllowed(origin))return json(res,403,{ok:false,error:'Origem não autorizada.'});
    const token=bearer(req); if(token&&db){ const sr=await db.query('SELECT user_id FROM app_sessions WHERE token_hash=$1',[sha256(token)]).catch(()=>({rows:[]})); const uid=sr.rows[0]?.user_id; if(uid)stopEngineForUser(uid,'Sessão encerrada pelo usuário.'); await db.query('DELETE FROM app_sessions WHERE token_hash=$1',[sha256(token)]).catch(()=>{}); } return json(res,200,{ok:true});
  }
  const u=await authUser(req).catch(()=>null);
  if(!u)return json(res,401,{ok:false,error:'Faça login para acessar o robô.'});
  return engineContext.run(engineForUser(u.id), async()=>{
  if(url.pathname.startsWith('/api/admin/')) {
    if(!originAllowed(origin))return json(res,403,{ok:false,error:'Origem não autorizada.'});
    if(!rateAllowed(req))return json(res,429,{ok:false,error:'Limite de requisições excedido.'});
    if(u.role!=='admin')return json(res,403,{ok:false,error:'Acesso exclusivo do administrador.'});
    if(req.method!=='POST')return json(res,405,{ok:false,error:'Método não permitido.'});
    try {
      const body=await readBody(req);
      if(url.pathname==='/api/admin/codes/send') {
        const email=String(body.email||'').trim().toLowerCase();
        const plan=String(body.plan||'free');
        const uses=Math.min(10000,Math.max(1,Number(body.maxUses)||1));
        const days=Math.max(0,Math.min(3650,Number(body.expiresInDays)||0));
        if(!/^\S+@\S+\.\S+$/.test(email))throw new Error('Informe um e-mail válido para receber o código.');
        const created=await createActivationCode(plan,uses,days);
        try {
          await sendActivationCodeEmail(email,created.code,created.plan,created.expiresAt);
        } catch(mailError) {
          await db.query('UPDATE activation_codes SET active=FALSE WHERE code_hash=$1',[sha256(created.code)]).catch(()=>{});
          console.error('Falha no envio do código de ativação:',mailError.message);
          throw new Error('Não foi possível enviar o e-mail. O código foi desativado; confira a configuração SMTP no Render.');
        }
        return json(res,200,{ok:true,sent:true,email,plan:created.plan,expiresAt:created.expiresAt,maxUses:created.maxUses,message:'Código enviado por e-mail.'});
      }
      if(url.pathname==='/api/admin/codes') {
        const count=Math.min(100,Math.max(1,Number(body.count)||1)), plan=String(body.plan||'free'), uses=Math.min(10000,Math.max(1,Number(body.maxUses)||1)), days=Math.max(0,Math.min(3650,Number(body.expiresInDays)||0));
        const codes=[]; for(let i=0;i<count;i++)codes.push(await createActivationCode(plan,uses,days));
        return json(res,200,{ok:true,codes});
      }
      if(url.pathname==='/api/admin/users') {
        const r=await db.query(`SELECT id,email,display_name,role,plan,status,created_at,last_login_at FROM app_users ORDER BY created_at DESC LIMIT 300`);
        return json(res,200,{ok:true,users:r.rows.map(x=>({...safeUser(x),createdAt:x.created_at,lastLoginAt:x.last_login_at}))});
      }
      if(url.pathname==='/api/admin/user-status') {
        const id=Number(body.userId), status=String(body.status); if(!Number.isSafeInteger(id)||id<=0||!['active','suspended'].includes(status))throw new Error('Usuário ou status inválido.');
        if(id===Number(u.id))throw new Error('O administrador não pode suspender a própria conta.');
        await db.query('UPDATE app_users SET status=$1,updated_at=NOW() WHERE id=$2 AND role=\'user\'',[status,id]);
        if(status==='suspended'){stopEngineForUser(id,'Conta suspensa pelo administrador.');await db.query('DELETE FROM app_sessions WHERE user_id=$1',[id]);}
        return json(res,200,{ok:true});
      }
      return json(res,404,{ok:false,error:'Rota administrativa não encontrada.'});
    } catch(e){return json(res,400,{ok:false,error:e.message||'Falha administrativa.'});}
  }
  if(url.pathname==='/api/robot/status'&&req.method==='GET'){
    try {
      const status=statusSnapshot();
      const requestedMode=status.mode==='REAL'?'REAL':normalizeMode(url.searchParams.get('mode')||'DEMO');
      const motorBusy=!!(currentRobot()&&status.busy);
      const mode=motorBusy?status.mode:requestedMode;
      const dailyDay=saoPauloDayKey();
      const dailyProfit=await readDailyProfit(u.id,mode,dailyDay);
      status.mode=mode;
      status.dailyProfit=dailyProfit;
      status.dailyDay=dailyDay;
      if(!motorBusy)status.dailyTarget=null;
      status.dailyTargetReached=status.dailyTarget!==null&&status.dailyTarget!==undefined&&Number.isFinite(Number(status.dailyTarget))&&dailyProfit>=Number(status.dailyTarget);
      return json(res,200,{ok:true,status});
    } catch(error) { return json(res,503,{ok:false,error:error.message||'Não foi possível consultar a meta diária.'}); }
  }
  const protectedPaths=['/api/deriv/oauth/start','/api/deriv/oauth/status','/api/deriv/oauth/disconnect','/api/deriv/accounts','/api/deriv/session','/api/robot/start','/api/robot/stop','/api/robot/daily-reset'];
  if(!protectedPaths.includes(url.pathname))return json(res,404,{ok:false,error:'Rota não encontrada.'});
  if(url.pathname==='/api/deriv/oauth/status' && req.method==='GET') {
    const cr=await db.query('SELECT expires_at FROM deriv_credentials WHERE user_id=$1 LIMIT 1',[u.id]).catch(()=>({rows:[]}));
    const connected=!!cr.rows[0] && new Date(cr.rows[0].expires_at).getTime()>Date.now()+30000;
    return json(res,200,{ok:true,connected,expiresAt:connected?cr.rows[0].expires_at:null});
  }
  if(req.method!=='POST')return json(res,405,{ok:false,error:'Método não permitido.'});
  if(!originAllowed(origin))return json(res,403,{ok:false,error:'Origem não autorizada.'});
  if(!rateAllowed(req))return json(res,429,{ok:false,error:'Limite de requisições excedido.'});
  try {
    const body=await readBody(req);
    if(url.pathname==='/api/deriv/oauth/start') { const authUrl=await beginDerivOAuth(u.id); return json(res,200,{ok:true,authUrl}); }
    if(url.pathname==='/api/deriv/oauth/disconnect') { if(currentRobot()) stopRobot('Conta Deriv desconectada.'); await db.query('DELETE FROM deriv_credentials WHERE user_id=$1',[u.id]); return json(res,200,{ok:true}); }
    if(url.pathname==='/api/deriv/accounts') {const mode=normalizeMode(body.mode);const account=await getAccount(mode,u.id);return json(res,200,{ok:true,account,mode});}
    if(url.pathname==='/api/deriv/session')return json(res,410,{ok:false,error:'Sessões ligadas ao navegador foram desativadas. Use o motor do servidor.'});
    if(url.pathname==='/api/robot/start') {
      const mode=normalizeMode(body.mode);
      const status=await startRobot(body.config||{},mode,body.realConfirmation||'',body.symbols||DEFAULT_SYMBOLS,u.id);
      return json(res,200,{ok:true,status});
    }
    if(url.pathname==='/api/robot/stop') {
      if(currentRobot()) stopRobot('Parada solicitada pelo usuário.',true,true);
      return json(res,200,{ok:true,status:statusSnapshot()});
    }
    if(url.pathname==='/api/robot/daily-reset') {
      const mode=normalizeMode(body.mode);
      const engine=currentEngine();
      if(engineIsBusy(engine)) throw new Error('Pare o robô e aguarde qualquer compra ou contrato terminar antes de zerar o resultado diário.');
      const day=saoPauloDayKey();
      await db.query('DELETE FROM robot_daily_results WHERE user_id=$1 AND mode=$2 AND day=$3::date',[u.id,mode,day]);
      if(currentRobot() && robot.mode===mode) {
        robot.dailyProfit=0; robot.dailyTargetReached=false; robot.dailyDay=day;
        robot.profit=0; robot.operations=0; robot.history=[];
        robot.message='Resultado diário e histórico zerados por solicitação do usuário.';
        robot.updatedAt=Date.now();
      }
      return json(res,200,{ok:true,mode,day,dailyProfit:0,status:statusSnapshot()});
    }
  } catch(e) {return json(res,400,{ok:false,error:e.message||'Falha ao processar comando.'});}
  });
});
async function boot() {
  try { if(db) { await initializeDatabase(); } else console.warn('DATABASE_URL ausente.'); }
  catch(e) { console.error('Falha no PostgreSQL:',e.message); }
  server.listen(PORT,()=>console.log('Exnova Robo V18.3.2 backend online — OAuth PKCE — motores independentes por usuário — port '+PORT));
}
boot();
process.on('SIGTERM',()=>{for(const engine of engines.values())engineContext.run(engine,()=>{if(currentRobot()){robot.running=false;cleanupRobot();}});server.close(()=>{if(db)db.end().finally(()=>process.exit(0));else process.exit(0);});});
process.on('SIGINT',()=>{for(const engine of engines.values())engineContext.run(engine,()=>{if(currentRobot()){robot.running=false;cleanupRobot();}});server.close(()=>{if(db)db.end().finally(()=>process.exit(0));else process.exit(0);});});
