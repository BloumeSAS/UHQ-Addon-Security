/**
 * Script `sdk.js` chargé par les pages de connexion / inscription du panel.
 * Aucun moteur embarqué : il charge le script de VOTRE instance BloumeID (https://github.com/BloumeSAS/BloumeID), qui identifie
 * le navigateur ; l'addon vérifie ensuite le résultat côté serveur avec la clé secrète.
 *
 *   window.UHQSecurity.token('login')  → jeton à usage unique, à joindre à la requête du panel
 */
type Action = 'login' | 'register' | 'forgot' | 'test';
interface PublicConfig { bloumeid: { script: string; endpoint: string; publicKey: string } | null; badge: boolean }

const script = document.currentScript as HTMLScriptElement | null;
const BASE = (script?.src ?? `${location.origin}/addon-proxy/security/sdk.js`).replace(/sdk\.js(\?.*)?$/, '');

const withTimeout = <T>(p: Promise<T>, ms: number): Promise<T | null> =>
  Promise.race([p.catch(() => null), new Promise<null>((r) => setTimeout(() => r(null), ms))]);

let cfgPromise: Promise<PublicConfig | null> | null = null;
function config(): Promise<PublicConfig | null> {
  cfgPromise ??= fetch(`${BASE}api/public/config`, { credentials: 'omit' }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  return cfgPromise;
}

let libPromise: Promise<any> | null = null;
/** Script UMD servi par l'instance BloumeID. Son global `window.BloumeID` est un objet de modules : la classe est `.BloumeID`. */
function library(src: string): Promise<any> {
  const w = window as any;
  const client = () => (typeof w.BloumeID === 'function' ? w.BloumeID : w.BloumeID?.BloumeID ?? null);
  if (client()) return Promise.resolve(client());
  libPromise ??= new Promise((resolve) => {
    const s = document.createElement('script');
    s.src = src;
    s.async = true;
    s.onload = () => resolve(client());
    s.onerror = () => { libPromise = null; resolve(null); };
    document.head.appendChild(s);
  });
  return libPromise;
}

function browserSummary(): string {
  const ua = navigator.userAgent;
  const b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Other';
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'Other';
  return `${b} - ${os}`;
}

async function collect(action: Action): Promise<{ token: string; assessment?: unknown }> {
  const cfg = await config();
  const signals: Record<string, unknown> = { browser: browserSummary() };
  const b = cfg?.bloumeid;
  if (b) {
    await withTimeout((async () => {
      const BloumeID = await library(b.script);
      const r: any = await new BloumeID({ apiKey: b.publicKey, endpoint: b.endpoint }).get({ tag: { flow: action } });
      signals.requestId = r?.requestId;
      if (r?.sealedResult) signals.sealed = r.sealedResult;
    })(), 6000);
  }
  const res = await fetch(`${BASE}api/public/collect`, {
    method: 'POST', credentials: 'omit', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, signals }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

const api = {
  /** Jeton à joindre à la requête du panel (undefined si la collecte échoue : le panel applique alors sa politique). */
  token: (action: Action) => withTimeout(collect(action).then((r) => r.token), 9000).then((t) => t ?? undefined),
  collect,
  config,
};
(window as any).UHQSecurity = api;
export default api;
