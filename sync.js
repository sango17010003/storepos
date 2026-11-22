import { createClient } from '@supabase/supabase-js';
import crypto from 'crypto';

// Secrets stay 100% on Vercel Server (Never sent to browser)
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

// Simple in-memory IP rate limiter (Max 30 requests/min per IP)
const ipRateMap = new Map();

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method Not Allowed' });

  // 1. Bot & Rate-Limit Protection
  const clientIp = req.headers['x-forwarded-for']?.split(',')[0] || 'unknown';
  const now = Date.now();
  const record = ipRateMap.get(clientIp) || { count: 0, start: now };
  if (now - record.start > 60000) { record.count = 1; record.start = now; }
  else { record.count++; }
  ipRateMap.set(clientIp, record);
  if (record.count > 30) return res.status(429).json({ error: 'Too many requests. Slow down.' });

  // 2. Honeypot Bot Trap Check
  if (req.body.b_trap_name) {
    return res.status(403).json({ error: 'Bot signature blocked.' });
  }

  // 3. Strict Input Validation & SQL Injection Prevention
  const { action, gstin, payload } = req.body;
  if (!gstin || !/^[0-9A-Z]{15}$/.test(gstin)) {
    return res.status(400).json({ error: 'Invalid GSTIN format.' });
  }

  try {
    // Parameterized Supabase ORM queries automatically neutralize SQL Injection
    if (action === 'RECORD_SALE') {
      const safeAmount = Number(payload?.numericTotal);
      if (isNaN(safeAmount) || safeAmount < 0) {
        return res.status(400).json({ error: 'Invalid bill amount.' });
      }

      const { data, error } = await supabase
        .from('sales')
        .insert([{
          gstin: gstin,
          invoice_number: String(payload.invoiceNo || '').replace(/[^a-zA-Z0-9-]/g, ''),
          total_amount: safeAmount,
          payment_mode: String(payload.paymentMode || 'CASH').slice(0, 15),
          bill_data: payload,
          created_at: new Date().toISOString()
        }]);

      if (error) throw error;
      return res.status(200).json({ success: true });
    }

    return res.status(400).json({ error: 'Invalid action.' });
  } catch (err) {
    console.error('Server Sync Error:', err.message);
    return res.status(500).json({ error: 'Internal server error.' });
  }
}