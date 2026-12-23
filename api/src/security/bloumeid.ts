/**
 * Vérification côté serveur auprès de VOTRE instance BloumeID (https://github.com/BloumeSAS/BloumeID), sans SDK :
 * résultat scellé (AES-256-GCM, clé dérivée de la clé secrète) déchiffré localement, sinon lecture de la demande par l'API.
 */
import { createDecipheriv, createHash } from 'crypto';

export interface Verified {
  requestId: string;
  visitorId: string;
  thumbmark: string;
  hardwareHash: string;
  dangerLevel: number;
  action?: string;
  createdAt: string;
  flags: Partial<Record<'isBot' | 'isSpoofed' | 'isVpn' | 'isTor' | 'isDatacenter' | 'isProxy' | 'isIncognito', boolean>>;
}
export interface Verification { ok: boolean; result?: Verified; reason?: 'unreachable' | 'rejected' }

const complete = (v: any): v is Verified => !!v && typeof v.requestId === 'string' && typeof v.visitorId === 'string' && typeof v.createdAt === 'string';

export function unseal(secretKey: string, sealed: string): Verified | null {
  const parts = sealed.split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') return null;
  try {
    const key = createHash('sha256').update(`bloumeid-seal-v1:${secretKey}`, 'utf8').digest();
    const [iv, data, tag] = parts.slice(1).map((x) => Buffer.from(x, 'base64url'));
    if (iv.length !== 12 || tag.length !== 16) return null;
    const d = createDecipheriv('aes-256-gcm', key, iv);
    d.setAuthTag(tag);
    const v = JSON.parse(Buffer.concat([d.update(data), d.final()]).toString('utf8'));
    return complete(v) ? v : null;
  } catch {
    return null;
  }
}

export async function verify(base: string, secretKey: string, requestId: string, sealed: string, timeoutMs = 3000): Promise<Verification> {
  if (sealed) {
    const v = unseal(secretKey, sealed);
    if (v && v.requestId === requestId) return { ok: true, result: v };
  }
  if (!/^req_[0-9a-zA-Z_]+$/.test(requestId)) return { ok: false, reason: 'rejected' };
  try {
    const res = await fetch(`${base}/api/v1/requests/${encodeURIComponent(requestId)}`, {
      headers: { Accept: 'application/json', Authorization: `Bearer ${secretKey}`, 'X-BloumeID-Secret': secretKey },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status >= 500) return { ok: false, reason: 'unreachable' };
    const v = res.ok ? await res.json() : null;
    return complete(v) ? { ok: true, result: v } : { ok: false, reason: 'rejected' };
  } catch {
    return { ok: false, reason: 'unreachable' };
  }
}

export async function alive(base: string): Promise<boolean> {
  try {
    return (await fetch(`${base}/api/health`, { signal: AbortSignal.timeout(2500) })).ok;
  } catch {
    return false;
  }
}
