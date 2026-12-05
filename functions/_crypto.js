// Server-only AES-256-GCM helper for Cloudflare Pages Functions
const encoder = new TextEncoder();
const decoder = new TextDecoder();

async function importAesKey(base64Key) {
  if (!base64Key) {
    throw new Error("DATA_ENCRYPTION_KEY is not configured");
  }
  const binary = atob(base64Key.trim());
  const rawKey = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    rawKey[i] = binary.charCodeAt(i);
  }
  if (rawKey.length !== 32) {
    throw new Error("DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits)");
  }
  return crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptSensitiveValue(value, base64Key) {
  if (value === null || value === undefined || value === "") return null;
  const key = await importAesKey(base64Key);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(String(value))
  );

  const combined = new Uint8Array(iv.length + cipherBuffer.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(cipherBuffer), iv.length);

  let bin = "";
  for (let i = 0; i < combined.length; i++) {
    bin += String.fromCharCode(combined[i]);
  }
  return `v1:${btoa(bin)}`;
}

export async function decryptSensitiveValue(payload, base64Key) {
  if (!payload || typeof payload !== "string") return null;
  const rawPayload = payload.startsWith("v1:") ? payload.slice(3) : payload;
  const key = await importAesKey(base64Key);

  const binary = atob(rawPayload);
  const combined = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    combined[i] = binary.charCodeAt(i);
  }

  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);

  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );
  return decoder.decode(plainBuffer);
}

export function maskGstin(gstin) {
  if (!gstin || typeof gstin !== "string" || gstin.length < 6) return "****";
  return `${gstin.slice(0, 3)}****${gstin.slice(-3)}`;
}

export function maskEmail(email) {
  if (!email || !email.includes("@")) return "****";
  const [user, domain] = email.split("@");
  return `${user.slice(0, 2)}***@${domain}`;
}
