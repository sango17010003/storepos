// functions/api/sync.js — Cloudflare Pages Function (Hardened Online Multi-Tenant Sync)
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
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expectedSig = await hmacHex(secret, data);
  const sigHex = Array.from(fromBase64Url(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
  if (!safeCompare(sigHex, expectedSig)) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(data)));
    if (!payload.exp || Date.now() > Number(payload.exp)) return null;
    if (String(payload.gstin || '').toUpperCase() !== expectedGstin) return null;
    if (expectedFp && payload.fp && payload.fp !== expectedFp) return null;
    if (!['OWNER', 'STAFF', 'ADMIN_MASTER'].includes(payload.role)) return null;
    return payload;
  } catch {
    return null;
  }
}

function hasRequiredRole(session, allowedRoles) {
  return Boolean(session && allowedRoles.includes(session.role));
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

    const recordSyncFailure = async () => {
      const { data: latest } = await supabase
        .from('auth_rate_limits')
        .select('fail_count')
        .eq('rate_key', rateKey)
        .maybeSingle();
      const fails = Number(latest?.fail_count ?? rateRow?.fail_count ?? 0) + 1;
      const holdMs = fails >= 8 ? 60000 : (fails >= 5 ? 30000 : 0);
      const lockUntil = holdMs > 0 ? new Date(Date.now() + holdMs).toISOString() : null;
      await supabase.from('auth_rate_limits').upsert({
        rate_key: rateKey,
        fail_count: fails,
        lock_until: lockUntil,
        updated_at: nowIso
      });
    };

    const claimEventScoped = async (scopedEventId) => {
      if (!scopedEventId) return { ok: true };
      const { data: dup } = await supabase
        .from('processed_events')
        .select('event_id')
        .eq('gstin', cleanGstin)
        .eq('event_id', scopedEventId)
        .maybeSingle();
      if (dup) return { ok: false, status: 409, error: 'Duplicate event ID blocked.' };

      const { error: evErr } = await supabase
        .from('processed_events')
        .insert([{ event_id: scopedEventId, gstin: cleanGstin, created_at: nowIso }]);
      if (evErr) {
        if (evErr.code === '23505') return { ok: false, status: 409, error: 'Duplicate event ID blocked.' };
        throw evErr;
      }
      return { ok: true };
    };

    const cleanEventId = eventId ? String(eventId).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 100) : '';

    if (action === 'PAYMENT_WEBHOOK') {
      if (!cleanEventId) {
        await recordSyncFailure();
        return jsonResponse({ error: 'Webhook eventId required.' }, 400, headers);
      }
      const reqTs = Number(timestamp);
      if (!reqTs || Math.abs(Date.now() - reqTs) > 5 * 60 * 1000) {
        await recordSyncFailure();
        return jsonResponse({ error: 'Expired or invalid webhook timestamp.' }, 401, headers);
      }
      const expectedSig = await hmacHex(
        env.PAYMENT_WEBHOOK_SECRET || env.JWT_SECRET,
        `${cleanEventId}:${reqTs}:${cleanGstin}`
      );
      if (!safeCompare(signature, expectedSig)) {
        await recordSyncFailure();
        return jsonResponse({ error: 'Invalid webhook signature.' }, 401, headers);
      }
      const claimed = await claimEventScoped(`WH_${cleanEventId}`);
      if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
      return jsonResponse({ success: true, verified: true }, 200, headers);
    }

    const session = await verifySession(
      request.headers.get('Authorization'),
      cleanGstin,
      fingerprint,
      env.JWT_SECRET
    );
    if (!session) {
      await recordSyncFailure();
      return jsonResponse({ error: 'Forbidden: Invalid session or GSTIN ownership mismatch.' }, 403, headers);
    }

    const ALLOWED_ACTIONS = [
      'RECORD_SALE',
      'CANCEL_SALE',
      'STORE_META_SYNC',
      'CREDIT_NOTE',
      'SETTLE_DUE',
      'VISITOR_BOOKING',
      'DELETE_STORE_SCHEDULED',
      'RESTART_STORE'
    ];
    if (!ALLOWED_ACTIONS.includes(action)) {
      return jsonResponse({ error: 'Invalid action.' }, 400, headers);
    }

    const { data: storeGuard } = await supabase
      .from('store_profiles')
      .select('is_deleted')
      .eq('gstin', cleanGstin)
      .maybeSingle();

    if (storeGuard?.is_deleted && action !== 'RESTART_STORE') {
      return jsonResponse({ error: 'Store is locked pending deletion/recovery.' }, 423, headers);
    }

    if (
      ['STORE_META_SYNC', 'DELETE_STORE_SCHEDULED', 'RESTART_STORE'].includes(action) &&
      !hasRequiredRole(session, ['OWNER', 'ADMIN_MASTER'])
    ) {
      await supabase.from('security_incidents').insert([{
        incident_type: 'PRIVILEGE_ESCALATION_ATTEMPT',
        severity: 'HIGH',
        details: { gstin: cleanGstin, role: session.role, action, ip: clientIp }
      }]);
      return jsonResponse({ error: 'Forbidden: Admin or Owner session required.' }, 403, headers);
    }

    const serialized = JSON.stringify(payload || {});
    if (serialized.length > 250000) {
      return jsonResponse({ error: 'Payload exceeds size limit.' }, 413, headers);
    }

    const lockKey = `${cleanGstin}:${cleanEventId || action}`;
    if (storeLocks.has(lockKey)) {
      return jsonResponse({ error: 'Concurrent request blocked.' }, 409, headers);
    }
    storeLocks.add(lockKey);

    let insertedEventId = '';
    try {
      if (action === 'RECORD_SALE') {
        const safeAmount = Number(payload?.numericTotal);
        if (!Number.isFinite(safeAmount) || safeAmount < 0 || safeAmount > 10000000) {
          return jsonResponse({ error: 'Invalid bill amount.' }, 400, headers);
        }
        const cleanInvoiceNo = String(payload?.invoiceNo || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 40);
        if (!cleanInvoiceNo) return jsonResponse({ error: 'Invoice number required.' }, 400, headers);

        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const integrityHash = await sha256Hex(`${cleanGstin}:${cleanInvoiceNo}:${safeAmount}:${serialized}`);
        const { error } = await supabase.from('sales').insert([{
          gstin: cleanGstin,
          encrypted_gstin: await encryptSensitiveData(cleanGstin, encryptionKey),
          invoice_number: cleanInvoiceNo,
          total_amount: safeAmount,
          payment_mode: String(payload?.paymentMode || 'CASH').replace(/[^a-zA-Z0-9_ -]/g, '').slice(0, 20),
          status: String(payload?.status || 'ACTIVE').slice(0, 30),
          integrity_hash: integrityHash,
          bill_data: payload,
          encrypted_bill_data: await encryptSensitiveData(serialized, encryptionKey),
          created_at: nowIso
        }]);
        if (error) throw error;
        return jsonResponse({ success: true, integrityHash }, 200, headers);
      }

      if (action === 'CANCEL_SALE') {
        const cleanInvoiceNo = String(payload?.invoiceNo || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 40);
        if (!cleanInvoiceNo) return jsonResponse({ error: 'Invoice number required.' }, 400, headers);

        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const { error } = await supabase
          .from('sales')
          .update({ status: 'CANCELLED', cancelled_at: nowIso })
          .eq('gstin', cleanGstin)
          .eq('invoice_number', cleanInvoiceNo);
        if (error) throw error;
        return jsonResponse({ success: true, invoiceNo: cleanInvoiceNo }, 200, headers);
      }

      if (action === 'STORE_META_SYNC') {
        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const { error } = await supabase.from('store_meta').upsert({
          gstin: cleanGstin,
          categories: Array.isArray(payload?.categories) ? payload.categories.slice(0, 100) : [],
          category_gst_map: payload?.categoryGstMap && typeof payload.categoryGstMap === 'object' ? payload.categoryGstMap : {},
          voucher_prefix: String(payload?.voucherPrefix || 'INV-2026').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 20),
          voucher_seq: Math.max(1, Math.min(99999999, Number(payload?.voucherSeq || 1))),
          favorites: Array.isArray(payload?.favorites) ? payload.favorites.slice(0, 500) : [],
          updated_at: nowIso
        });
        if (error) throw error;
        return jsonResponse({ success: true, action }, 200, headers);
      }

      if (action === 'CREDIT_NOTE') {
        const cnId = String(payload?.id || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 50);
        const cleanInvoiceNo = String(payload?.invoiceNo || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 40);
        const amount = Number(payload?.amount || 0);
        const remaining = Number(payload?.remaining ?? amount);
        if (
          !cnId ||
          !cleanInvoiceNo ||
          !Number.isFinite(amount) ||
          amount <= 0 ||
          !Number.isFinite(remaining) ||
          remaining < 0 ||
          remaining > amount
        ) {
          return jsonResponse({ error: 'Invalid credit note payload.' }, 400, headers);
        }

        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const { error } = await supabase.from('credit_notes').upsert({
          id: cnId,
          gstin: cleanGstin,
          invoice_no: cleanInvoiceNo,
          party_name: String(payload?.partyName || 'Walk-in Customer').slice(0, 120),
          party_key: String(payload?.partyKey || '').toLowerCase().slice(0, 120),
          amount,
          remaining,
          status: remaining > 0 ? 'OPEN' : 'REDEEMED',
          updated_at: nowIso
        });
        if (error) throw error;
        return jsonResponse({ success: true, action }, 200, headers);
      }

      if (action === 'SETTLE_DUE') {
        const invoiceNo = String(payload?.invoiceNo || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 40);
        const mode = String(payload?.mode || 'CASH').toUpperCase();
        const amount = Number(payload?.amount || 0);
        if (!invoiceNo || !['CASH', 'UPI', 'CARD'].includes(mode) || !Number.isFinite(amount) || amount <= 0) {
          return jsonResponse({ error: 'Invalid settlement payload.' }, 400, headers);
        }

        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const { data: updatedInv, error: invErr } = await supabase
          .from('store_invoices')
          .update({ status: 'SETTLED', balance_due: 0, settled_mode: mode, settled_at: nowIso })
          .eq('gstin', cleanGstin)
          .eq('invoice_number', invoiceNo)
          .neq('status', 'SETTLED')
          .select('invoice_number');
        if (invErr) throw invErr;
        if (!updatedInv || updatedInv.length === 0) {
          if (insertedEventId) {
            await supabase.from('processed_events').delete().eq('event_id', insertedEventId).eq('gstin', cleanGstin);
          }
          return jsonResponse({ error: 'Invoice not found or already settled.' }, 409, headers);
        }

        const { error: setErr } = await supabase.from('daily_settlements').insert([{
          gstin: cleanGstin,
          invoice_no: invoiceNo,
          payment_mode: mode,
          amount,
          settled_at: nowIso
        }]);
        if (setErr) throw setErr;
        return jsonResponse({ success: true, action }, 200, headers);
      }

      if (action === 'VISITOR_BOOKING') {
        const safeAmount = Number(payload?.numericTotal);
        if (!Number.isFinite(safeAmount) || safeAmount < 0 || safeAmount > 10000000) {
          return jsonResponse({ error: 'Invalid visitor booking amount.' }, 400, headers);
        }

        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const { error } = await supabase.from('sales').insert([{
          gstin: cleanGstin,
          encrypted_gstin: await encryptSensitiveData(cleanGstin, encryptionKey),
          invoice_number: String(payload?.invoiceNo || '').slice(0, 40),
          total_amount: safeAmount,
          payment_mode: String(payload?.paymentMode || 'UPI').slice(0, 20),
          status: 'VISITOR_BOOKED',
          bill_data: payload,
          encrypted_bill_data: await encryptSensitiveData(serialized, encryptionKey),
          created_at: nowIso
        }]);
        if (error) throw error;
        return jsonResponse({ success: true, action }, 200, headers);
      }

      if (action === 'DELETE_STORE_SCHEDULED') {
        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const { error } = await supabase
          .from('store_profiles')
          .update({
            is_deleted: true,
            deletion_scheduled_at: nowIso,
            deletion_meta: payload || {}
          })
          .eq('gstin', cleanGstin);
        if (error) throw error;
        return jsonResponse({ success: true, action }, 200, headers);
      }

      if (action === 'RESTART_STORE') {
        if (cleanEventId) {
          const claimed = await claimEventScoped(cleanEventId);
          if (!claimed.ok) return jsonResponse({ error: claimed.error }, claimed.status, headers);
          insertedEventId = cleanEventId;
        }

        const { error } = await supabase
          .from('store_profiles')
          .update({
            is_deleted: false,
            deletion_scheduled_at: null,
            deletion_meta: null
          })
          .eq('gstin', cleanGstin);
        if (error) throw error;
        return jsonResponse({ success: true, action }, 200, headers);
      }

      return jsonResponse({ error: 'Invalid action.' }, 400, headers);
    } catch (innerErr) {
      if (insertedEventId) {
        await supabase
          .from('processed_events')
          .delete()
          .eq('event_id', insertedEventId)
          .eq('gstin', cleanGstin);
      }
      throw innerErr;
    } finally {
      storeLocks.delete(lockKey);
    }
  } catch (err) {
    console.error('Server Sync Error:', err?.message || err);
    return jsonResponse({ error: 'Internal server error.' }, 500, headers);
  }
}
