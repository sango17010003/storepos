// functions/api/auth-gate.js — Cloudflare Turnstile + Resend Auth Gate
import { createClient } from '@supabase/supabase-js';

function getCorsHeaders(origin, allowedOrigins) {
  const isAllowed = allowedOrigins.length === 0 || (origin && allowedOrigins.includes(origin));
  return {
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': isAllowed && origin ? origin : (allowedOrigins[0] || 'null'),
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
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

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function hashSecretPbkdf2(secret, saltB64) {
  const saltBytes = saltB64 ? fromBase64Url(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const usedSalt = saltB64 || toBase64Url(saltBytes);
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(secret)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: saltBytes, iterations: 100000, hash: 'SHA-256' }, keyMat, 256);
  const hex = Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, '0')).join('');
  return `${usedSalt}:${hex}`;
}

function safeCompare(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifySecretPbkdf2(secret, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [saltB64, expectedHex] = stored.split(':');
  const recomputed = await hashSecretPbkdf2(secret, saltB64);
  const [, actualHex] = recomputed.split(':');
  return safeCompare(actualHex, expectedHex);
}

async function blindIndexHash(value, pepper) {
  return sha256Hex(`${pepper}:BLIND:${String(value || '').trim().toLowerCase()}`);
}

async function deriveAesKey(secretKey) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(secretKey)));
  return crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function encryptPII(plainText, secretKey) {
  if (plainText === null || plainText === undefined || plainText === '') return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(secretKey);
  const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(String(plainText)));
  const combined = new Uint8Array(iv.length + cipherBuf.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(cipherBuf), iv.length);
  return toBase64Url(combined);
}

async function decryptPII(cipherB64Url, secretKey) {
  if (!cipherB64Url) return '';
  const combined = fromBase64Url(cipherB64Url);
  const iv = combined.slice(0, 12);
  const data = combined.slice(12);
  const key = await deriveAesKey(secretKey);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
  return new TextDecoder().decode(plainBuf);
}

function getPayloadEncryptionKey(env) {
  return env.DATA_ENCRYPTION_KEY || env.JWT_SECRET;
}

async function encryptSensitivePayloadField(value, env) {
  if (!value) return null;
  const cipher = await encryptPII(String(value), getPayloadEncryptionKey(env));
  return cipher ? `enc.v1.aes256gcm.${cipher}` : null;
}

async function signSessionToken(payloadObj, secret) {
  const data = toBase64Url(new TextEncoder().encode(JSON.stringify(payloadObj)));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return `${data}.${toBase64Url(new Uint8Array(sigBuf))}`;
}

async function verifyTurnstile(token, ip, secretKey) {
  if (!secretKey) return true;
  if (!token) return false;
  const fd = new FormData();
  fd.append('secret', secretKey);
  fd.append('response', token);
  if (ip) fd.append('remoteip', ip);

  const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body: fd
  });
  const outcome = await resp.json();
  return Boolean(outcome.success);
}

async function sendOtpViaResend(toEmail, otpCode, shopName, purpose, resendKey, domain) {
  if (!resendKey) {
    throw new Error('RESEND_API_KEY is not configured in Cloudflare Environment Variables.');
  }
  const sender = domain && domain.trim()
    ? `StorePOS Security <no-reply@${domain.trim()}>`
    : 'StorePOS Security <onboarding@resend.dev>';

  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${resendKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: sender,
      to: [toEmail],
      subject: `${otpCode} is your StorePOS ${purpose} Verification Code`,
      html: `
        <div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
          <h2 style="margin:0 0 8px;color:#0f172a;">StorePOS Cloud Security</h2>
          <p style="margin:0 0 16px;color:#475569;font-size:14px;">Store: <strong>${shopName}</strong></p>
          <p style="margin:0 0 8px;color:#334155;font-size:13px;">Your 8-digit verification code for <strong>${purpose}</strong> is:</p>
          <div style="font-size:28px;font-weight:bold;letter-spacing:6px;padding:14px 20px;background:#f8fafc;border:1px dashed #cbd5e1;border-radius:8px;text-align:center;color:#059669;">
            ${otpCode}
          </div>
          <p style="margin:16px 0 0;font-size:12px;color:#64748b;">This code expires in 5 minutes. Never share it with counter staff.</p>
        </div>`
    })
  });

  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Email delivery failed (${resp.status}): ${errText.slice(0, 120)}`);
  }
}

export async function onRequestOptions(context) {
  const allowed = String(context.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  return new Response(null, { status: 204, headers: getCorsHeaders(context.request.headers.get('Origin'), allowed) });
}

export async function onRequestGet(context) {
  const { request, env } = context;
  const allowedOrigins = String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const headers = getCorsHeaders(request.headers.get('Origin') || '', allowedOrigins);
  return jsonResponse({
    turnstileSiteKey: env.TURNSTILE_SITE_KEY || '',
    turnstileEnabled: Boolean(env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY),
    emailProviderConfigured: Boolean(env.RESEND_API_KEY)
  }, 200, headers);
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

  try {
    const body = await request.json();
    if (isProd && (body?.debug === true || body?.devMode === true)) {
      return jsonResponse({ error: 'Debug mode disabled in production.' }, 403, headers);
    }
    if (body?.b_trap_name) {
      await supabase.from('security_incidents').insert([{ incident_type: 'BOT_HONEYPOT', severity: 'MEDIUM', details: { ip: clientIp } }]);
      return jsonResponse({ error: 'Bot blocked.' }, 403, headers);
    }

    const { action, gstin, email, password, staffPin, adminPin, otpCode, turnstileToken, fingerprint, shopName, waPhone, setupPin, setupStaffPin, storeVertical } = body || {};
    const cleanGstin = String(gstin || '').trim().toUpperCase();
    if (!/^[0-9A-Z]{15}$/.test(cleanGstin)) {
      return jsonResponse({ error: 'Invalid 15-digit GSTIN.' }, 400, headers);
    }

    const rateKey = `${clientIp}:${cleanGstin}:${action}`;
    const { data: rateRow } = await supabase.from('auth_rate_limits').select('fail_count, lock_until').eq('rate_key', rateKey).maybeSingle();
    if (rateRow?.lock_until && new Date(rateRow.lock_until) > new Date()) {
      const waitSec = Math.ceil((new Date(rateRow.lock_until) - new Date()) / 1000);
      return jsonResponse({ error: `Rate limit hold: retry in ${waitSec}s.`, waitSec }, 429, headers);
    }

    const recordFailure = async () => {
      const fails = (rateRow?.fail_count || 0) + 1;
      const holdMs = fails >= 5 ? 60000 : (fails >= 3 ? 30000 : 0);
      const lockUntil = holdMs > 0 ? new Date(Date.now() + holdMs).toISOString() : null;
      await supabase.from('auth_rate_limits').upsert({ rate_key: rateKey, fail_count: fails, lock_until: lockUntil, updated_at: nowIso });
      return holdMs > 0 ? Math.ceil(holdMs / 1000) : 0;
    };

    // 1. REQUEST_OTP
    if (action === 'REQUEST_OTP') {
      const turnstileConfigured = Boolean(env.TURNSTILE_SECRET_KEY && String(env.TURNSTILE_SECRET_KEY).trim());
      if (turnstileConfigured) {
        const okHuman = await verifyTurnstile(turnstileToken, clientIp, env.TURNSTILE_SECRET_KEY);
        if (!okHuman) {
          return jsonResponse({
            error: !turnstileToken
              ? 'Turnstile token missing. Please wait for Success! and click Accept & Send OTP once.'
              : 'Cloudflare Turnstile bot check failed. Please complete the captcha.'
          }, 403, headers);
        }
      }

      const cleanEmail = String(email || '').trim().toLowerCase();
      const cleanWa = String(waPhone || '').replace(/\D/g, '');
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        return jsonResponse({ error: 'Valid email required.' }, 400, headers);
      }

      const emailIdx = await blindIndexHash(cleanEmail, env.JWT_SECRET);
      const waIdx = cleanWa ? await blindIndexHash(cleanWa, env.JWT_SECRET) : null;

      const { data: existing } = await supabase.from('store_profiles').select('gstin, password_hash, email_hash, is_deleted').eq('gstin', cleanGstin).maybeSingle();
      if (existing?.is_deleted) return jsonResponse({ error: 'Account locked for deletion.' }, 403, headers);

      if (existing) {
        if (!password || !(await verifySecretPbkdf2(password, existing.password_hash))) {
          const waitSec = await recordFailure();
          return jsonResponse({ error: waitSec ? `Invalid credentials. Hold ${waitSec}s.` : 'Invalid credentials.' }, 401, headers);
        }
        if (existing.email_hash && !safeCompare(existing.email_hash, emailIdx)) {
          const waitSec = await recordFailure();
          return jsonResponse({ error: waitSec ? `Email mismatch. Hold ${waitSec}s.` : 'Email mismatch.' }, 401, headers);
        }
      } else {
        if (!password || password.length < 8 || !/^\d{8}$/.test(String(setupPin || '')) || !/^\d{6}$/.test(String(setupStaffPin || ''))) {
          return jsonResponse({ error: 'Password (8+ chars), 8-digit Admin PIN, and 6-digit Staff PIN required.' }, 400, headers);
        }
        const { error: insErr } = await supabase.from('store_profiles').insert([{
          gstin: cleanGstin,
          shop_name: String(shopName || cleanGstin).trim().slice(0, 120),
          store_vertical: String(storeVertical || 'fmcg').slice(0, 30),
          email_hash: emailIdx,
          whatsapp_hash: waIdx,
          encrypted_email: await encryptPII(cleanEmail, env.JWT_SECRET),
          encrypted_whatsapp: cleanWa ? await encryptPII(cleanWa, env.JWT_SECRET) : null,
          password_hash: await hashSecretPbkdf2(password),
          admin_pin_hash: await hashSecretPbkdf2(setupPin),
          staff_pin_hash: await hashSecretPbkdf2(setupStaffPin),
          subscription_tier: 'trial',
          is_active_pro: false
        }]);
        if (insErr) throw insErr;
      }

      const arr = new Uint32Array(1);
      crypto.getRandomValues(arr);
      const otpPlain = String(10000000 + (arr[0] % 90000000));
      const otpHash = await hashSecretPbkdf2(otpPlain);

      await supabase.from('shop_dual_otps').upsert({
        gstin: cleanGstin,
        email_otp: otpHash,
        whatsapp_otp: otpHash,
        purpose: body.purpose || 'LOGIN',
        expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString()
      });

      await sendOtpViaResend(cleanEmail, otpPlain, shopName || cleanGstin, body.purpose || 'Login', env.RESEND_API_KEY, env.RESEND_DOMAIN);
      return jsonResponse({ success: true, message: '8-digit OTP sent via email.' }, 200, headers);
    }

    // 2. VERIFY_OTP
    if (action === 'VERIFY_OTP') {
      const { data: otpRec } = await supabase.from('shop_dual_otps').select('email_otp, expires_at').eq('gstin', cleanGstin).maybeSingle();
      const okOtp = otpRec && new Date(otpRec.expires_at) > new Date() && await verifySecretPbkdf2(String(otpCode || '').trim(), otpRec.email_otp);
      if (!okOtp) {
        const waitSec = await recordFailure();
        return jsonResponse({ error: waitSec ? `Invalid OTP. Hold ${waitSec}s.` : 'Invalid or expired OTP.' }, 401, headers);
      }

      await supabase.from('shop_dual_otps').delete().eq('gstin', cleanGstin);
      await supabase.from('auth_rate_limits').delete().eq('rate_key', rateKey);

      if (body.consentAccepted) {
        await supabase.from('consent_audit_logs').insert([{
          gstin: cleanGstin,
          owner_email_hash: email ? await blindIndexHash(email, env.JWT_SECRET) : null,
          consent_type: 'TERMS_PRIVACY_DPDP',
          consented_at: nowIso,
          ip_address: clientIp
        }]);
      }

      const { data: store } = await supabase.from('store_profiles').select('shop_name, store_vertical, subscription_tier, is_active_pro, is_super_admin, encrypted_email').eq('gstin', cleanGstin).maybeSingle();
      const token = await signSessionToken({ gstin: cleanGstin, role: 'OWNER', fp: fingerprint, exp: Date.now() + 12 * 60 * 60 * 1000 }, env.JWT_SECRET);
      const resolvedOwnerEmail = await decryptPII(store?.encrypted_email, env.JWT_SECRET);

      return jsonResponse({
        success: true,
        token,
        encryptedToken: await encryptSensitivePayloadField(token, env),
        gstin: cleanGstin,
        encryptedGstin: await encryptSensitivePayloadField(cleanGstin, env),
        shopName: store?.shop_name || shopName,
        storeVertical: store?.store_vertical || storeVertical || 'fmcg',
        ownerEmail: resolvedOwnerEmail,
        encryptedOwnerEmail: await encryptSensitivePayloadField(resolvedOwnerEmail, env),
        subscriptionTier: store?.subscription_tier || 'trial',
        isActivePro: Boolean(store?.is_active_pro),
        isSuperAdmin: Boolean(store?.is_super_admin)
      }, 200, headers);
    }

    // 3. STAFF_LOGIN
    if (action === 'STAFF_LOGIN') {
      if (turnstileToken && turnstileToken !== 'DEV_NO_TURNSTILE') {
        const okHuman = await verifyTurnstile(turnstileToken, clientIp, env.TURNSTILE_SECRET_KEY);
        if (!okHuman) return jsonResponse({ error: 'Cloudflare Turnstile bot check failed.' }, 403, headers);
      }

      const { data: store } = await supabase.from('store_profiles').select('gstin, shop_name, store_vertical, staff_pin_hash, subscription_tier, is_active_pro, is_deleted').eq('gstin', cleanGstin).maybeSingle();
      if (!store || store.is_deleted || !(await verifySecretPbkdf2(String(staffPin || '').trim(), store.staff_pin_hash))) {
        const waitSec = await recordFailure();
        return jsonResponse({ error: waitSec ? `Wrong Staff PIN. Hold ${waitSec}s.` : 'Invalid 6-digit Staff PIN.' }, 401, headers);
      }

      await supabase.from('auth_rate_limits').delete().eq('rate_key', rateKey);
      const token = await signSessionToken({ gstin: cleanGstin, role: 'STAFF', fp: fingerprint, exp: Date.now() + 12 * 60 * 60 * 1000 }, env.JWT_SECRET);
      return jsonResponse({
        success: true,
        token,
        encryptedToken: await encryptSensitivePayloadField(token, env),
        gstin: cleanGstin,
        encryptedGstin: await encryptSensitivePayloadField(cleanGstin, env),
        shopName: store.shop_name,
        storeVertical: store.store_vertical || 'fmcg',
        subscriptionTier: store.subscription_tier || 'trial',
        isActivePro: Boolean(store.is_active_pro)
      }, 200, headers);
    }

    // 4. VERIFY_ADMIN_PIN
    if (action === 'VERIFY_ADMIN_PIN') {
      const { data: store } = await supabase.from('store_profiles').select('gstin, admin_pin_hash, is_deleted').eq('gstin', cleanGstin).maybeSingle();
      if (!store || store.is_deleted || !(await verifySecretPbkdf2(String(adminPin || '').trim(), store.admin_pin_hash))) {
        const waitSec = await recordFailure();
        return jsonResponse({ error: waitSec ? `Wrong Admin PIN. Hold ${waitSec}s.` : 'Invalid 8-digit Admin PIN.' }, 401, headers);
      }

      await supabase.from('auth_rate_limits').delete().eq('rate_key', rateKey);
      const adminToken = await signSessionToken({ gstin: cleanGstin, role: 'ADMIN_MASTER', fp: fingerprint, exp: Date.now() + 2 * 60 * 60 * 1000 }, env.JWT_SECRET);
      return jsonResponse({
        success: true,
        adminToken,
        encryptedAdminToken: await encryptSensitivePayloadField(adminToken, env)
      }, 200, headers);
    }

    return jsonResponse({ error: 'Invalid action.' }, 400, headers);
  } catch (err) {
    return jsonResponse({ error: err.message || 'Authentication error.' }, 500, headers);
  }
}
