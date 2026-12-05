// functions/api/sync.js — Cloudflare Pages Function
import { createClient } from '@supabase/supabase-js';

const storeLocks = new Set();

function getCorsHeaders(origin, allowedOrigins) {
  const isAllowed = allowedOrigins.length === 0 || (origin && allowedOrigins.includes(origin));
  return {
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': isAllowed && origin ? origin : (allowedOrigins[0] || 'null'),
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Vary': 'Origin'
  };
}

function jsonResponse(body, status, headers) {
  return new Response(JSON.stringify(body), { status, headers });
}

function toBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(str.length / 4) * 4, '=');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function safeCompare(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sigBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function deriveAesKey(secretKey) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(secretKey)));
  return crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function encryptSensitiveData(plainValue, secretKey) {
  if (plainValue === null || plainValue === undefined || plainValue === '') return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(secretKey);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(String(plainValue))
  );
  const combined = new Uint8Array(iv.length + cipherBuf.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(cipherBuf), iv.length);
  return `enc.v1.aes256gcm.${toBase64Url(combined)}`;
}

async function verifySession(authHeader, expectedGstin, expectedFp, secret) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7);
  const parts = token.split('.');
  if (parts.length !== 2) return null;

  const [data, sig] = parts;
  const expectedSig = await hmacHex(secret, data);
  const bytes = fromBase64Url(sig);
  const sigHex = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  if (!safeCompare(sigHex, expectedSig)) return null;

  try {
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(data)));
    if (!payload.exp || Date.now() > payload.exp) return null;
    if (payload.gstin !== expectedGstin) return null;
    if (expectedFp && payload.fp && payload.fp !== expectedFp) return null;
    return payload;
  } catch {
    return null;
  }
}

export async function onRequestOptions(context) {
  const allowed = String(context.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  return new Response(null, { status: 204, headers: getCorsHeaders(context.request.headers.get('Origin'), allowed) });
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const allowedOrigins = String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const origin = request.headers.get('Origin') || '';
  const headers = getCorsHeaders(origin, allowedOrigins);
  const isProd = env.ENVIRONMENT === 'production';

  if (isProd && allowedOrigins.length > 0 && (!origin || !allowedOrigins.includes(origin))) {
    return jsonResponse({ error: 'CORS origin rejected.' }, 403, headers);
  }
  if (!(request.headers.get('Content-Type') || '').includes('application/json')) {
    return jsonResponse({ error: 'JSON required.' }, 415, headers);
  }
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_ROLE_KEY || !env.JWT_SECRET) {
    return jsonResponse({ error: 'Server secrets missing.' }, 500, headers);
  }

  const supabase = createClient(env.SUPABASE_URL, env.SUPABASE_SERVICE_ROLE_KEY);
  const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';
  const nowIso = new Date().toISOString();
  const encryptionKey = env.DATA_ENCRYPTION_KEY || env.JWT_SECRET;

  try {
    const body = await request.json();
    if (isProd && (body?.debug === true || body?.devMode === true)) {
      return jsonResponse({ error: 'Debug mode disabled in production.' }, 403, headers);
    }
    if (body?.b_trap_name) {
      await supabase.from('security_incidents').insert([{
        incident_type: 'BOT_HONEYPOT',
        severity: 'MEDIUM',
        details: { ip: clientIp }
      }]);
      return jsonResponse({ error: 'Bot signature blocked.' }, 403, headers);
    }

    const { action, gstin, eventId, timestamp, signature, fingerprint, payload } = body || {};
    const cleanGstin = String(gstin || '').trim().toUpperCase();
    if (!/^[0-9A-Z]{15}$/.test(cleanGstin)) {
      return jsonResponse({ error: 'Invalid 15-digit GSTIN format.' }, 400, headers);
    }

    // Persistent rate-limit check in PostgreSQL
    const rateKey = `sync:${clientIp}:${cleanGstin}`;
    const { data: rateRow } = await supabase
      .from('auth_rate_limits')
      .select('fail_count, lock_until')
      .eq('rate_key', rateKey)
      .maybeSingle();

    if (rateRow?.lock_until && new Date(rateRow.lock_until) > new Date()) {
      const waitSec = Math.ceil((new Date(rateRow.lock_until) - new Date()) / 1000);
      return jsonResponse({ error: `Rate limit hold: retry in ${waitSec}s.`, waitSec }, 429, headers);
    }

    // Verify webhook signature + 5-min timestamp OR verify bound tenant session token
    if (action === 'PAYMENT_WEBHOOK') {
      const reqTs = Number(timestamp);
      if (!reqTs || Math.abs(Date.now() - reqTs) > 5 * 60 * 1000) {
        return jsonResponse({ error: 'Expired or invalid webhook timestamp.' }, 401, headers);
      }
      const expectedSig = await hmacHex(
        env.PAYMENT_WEBHOOK_SECRET || env.JWT_SECRET,
        `${String(eventId || '')}:${reqTs}:${cleanGstin}`
      );
      if (!safeCompare(signature, expectedSig)) {
        return jsonResponse({ error: 'Invalid webhook signature.' }, 401, headers);
      }
      return jsonResponse({ success: true, verified: true }, 200, headers);
    }

    const session = await verifySession(
      request.headers.get('Authorization'),
      cleanGstin,
      fingerprint,
      env.JWT_SECRET
    );
    if (!session) {
      return jsonResponse({ error: 'Forbidden: Invalid session or GSTIN ownership mismatch.' }, 403, headers);
    }

    // Concurrency guard + Event ID idempotency check
    const cleanEventId = eventId ? String(eventId).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 100) : '';
    const lockKey = `${cleanGstin}:${cleanEventId || action}`;
    if (storeLocks.has(lockKey)) {
      return jsonResponse({ error: 'Concurrent request blocked.' }, 409, headers);
    }
    storeLocks.add(lockKey);

    try {
      if (cleanEventId) {
        const { data: dup } = await supabase
          .from('processed_events')
          .select('event_id')
          .eq('event_id', cleanEventId)
          .maybeSingle();
        if (dup) {
          return jsonResponse({ error: 'Duplicate event ID blocked.' }, 409, headers);
        }
        const { error: evErr } = await supabase
          .from('processed_events')
          .insert([{ event_id: cleanEventId, gstin: cleanGstin, created_at: nowIso }]);
        if (evErr) throw evErr;
      }

      if (action === 'RECORD_SALE') {
        const safeAmount = Number(payload?.numericTotal);
        if (!Number.isFinite(safeAmount) || safeAmount < 0 || safeAmount > 10000000) {
          return jsonResponse({ error: 'Invalid bill amount.' }, 400, headers);
        }
        const serialized = JSON.stringify(payload || {});
        if (serialized.length > 250000) {
          return jsonResponse({ error: 'Payload exceeds size limit.' }, 413, headers);
        }

        const cleanInvoiceNo = String(payload?.invoiceNo || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 40);
        const integrityHash = await sha256Hex(`${cleanGstin}:${cleanInvoiceNo}:${safeAmount}:${serialized}`);
        const encryptedGstin = await encryptSensitiveData(cleanGstin, encryptionKey);
        const encryptedBillData = await encryptSensitiveData(serialized, encryptionKey);

        const { error } = await supabase.from('sales').insert([{
          gstin: cleanGstin,
          encrypted_gstin: encryptedGstin,
          invoice_number: cleanInvoiceNo,
          total_amount: safeAmount,
          payment_mode: String(payload?.paymentMode || 'CASH').replace(/[^a-zA-Z0-9_ -]/g, '').slice(0, 20),
          status: 'ACTIVE',
          integrity_hash: integrityHash,
          bill_data: payload,
          encrypted_bill_data: encryptedBillData,
          created_at: nowIso
        }]);
        if (error) throw error;
        return jsonResponse({ success: true, integrityHash }, 200, headers);
      }

      if (action === 'CANCEL_SALE') {
        const cleanInvoiceNo = String(payload?.invoiceNo || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 40);
        if (!cleanInvoiceNo) {
          return jsonResponse({ error: 'Invoice number required.' }, 400, headers);
        }
        const { error } = await supabase
          .from('sales')
          .update({ status: 'CANCELLED', cancelled_at: nowIso })
          .eq('gstin', cleanGstin)
          .eq('invoice_number', cleanInvoiceNo);
        if (error) throw error;
        return jsonResponse({ success: true, invoiceNo: cleanInvoiceNo }, 200, headers);
      }

      return jsonResponse({ error: 'Invalid action.' }, 400, headers);
    } finally {
      storeLocks.delete(lockKey);
    }
  } catch (err) {
    console.error('Server Sync Error:', err.message);
    return jsonResponse({ error: 'Internal server error.' }, 500, headers);
  }
}
