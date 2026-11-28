/**
 * SDK de l'addon Sécurité — script `sdk.js` chargé par les pages de connexion / inscription du panel.
 *
 * Moteurs (tous open source, empaquetés ici, aucune requête vers un tiers par défaut) :
 *   - BloumeID (@bloume/id) : 104 signaux + sondes anti-spoof / anti-bot (détection des « mensonges » du navigateur,
 *     la même famille de tests que CreepJS) ;
 *   - ThumbmarkJS ; FingerprintJS (version open source, télémétrie désactivée).
 * Optionnels (configurés par l'admin, vérifiés CÔTÉ SERVEUR par l'addon) : serveur BloumeID auto-hébergé, Fingerprint.com Pro.
 *
 *   window.UHQSecurity.token('login')  → jeton à usage unique, à joindre à la requête du panel
 */
import { BloumeID } from '@bloume/id';
import { getFingerprint } from '@thumbmarkjs/thumbmarkjs';
import FingerprintJS from '@fingerprintjs/fingerprintjs';

type Action = 'login' | 'register' | 'forgot' | 'test';
interface PublicConfig {
  engines: {
    bloumeid: boolean; thumbmark: boolean; fingerprintjs: boolean;
    bloumeidServer: { endpoint: string; publicKey: string } | null;
    fingerprintPro: { publicKey: string; region: string } | null;
  };
  badge: boolean;
}

const script = document.currentScript as HTMLScriptElement | null;
const BASE = (script?.src ?? `${location.origin}/addon-proxy/security/sdk.js`).replace(/sdk\.js(\?.*)?$/, '');

const withTimeout = <T>(p: Promise<T>, ms: number): Promise<T | null> =>
  Promise.race([p.catch(() => null), new Promise<null>((r) => setTimeout(() => r(null), ms))]);

let cfgPromise: Promise<PublicConfig | null> | null = null;
function config(): Promise<PublicConfig | null> {
  cfgPromise ??= fetch(`${BASE}api/public/config`, { credentials: 'omit' }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  return cfgPromise;
}

function browserSummary(): string {
  const ua = navigator.userAgent;
  const b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Other';
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'Other';
  return `${b} · ${os}`;
}

async function collect(action: Action): Promise<{ token: string; assessment?: unknown }> {
  const cfg = await config();
  const e = cfg?.engines;
  const signals: Record<string, unknown> = { browser: browserSummary() };
  const jobs: Promise<unknown>[] = [];

  if (!e || e.bloumeid) {
    jobs.push(withTimeout((async () => {
      const d = await new BloumeID({ exclude: ['webrtc'], timeoutMs: 400 } as any).getFingerprintData();
      const as: any = (d.components as any)?.antiSpoof ?? {};
      signals.bloumeid = {
        fullHash: d.fullHash, hardwareHash: d.hardwareHash, signalsCount: d.signalsCount, durationMs: d.durationMs,
        antiSpoof: {
          isBot: !!as.isBot, isSpoofed: !!as.isSpoofed, isIncognito: !!as.isIncognito, isVirtualMachine: !!as.isVirtualMachine, webdriver: !!as.webdriver,
          automationArtifacts: (as.automationArtifacts ?? []).slice(0, 10), canvasNoiseDetected: !!as.canvasNoiseDetected, audioNoiseDetected: !!as.audioNoiseDetected,
          prototypeTampered: !!as.prototypeTampered, tamperedFunctions: (as.tamperedFunctions ?? []).slice(0, 10), stackEngineMismatch: !!as.stackEngineMismatch,
          timezoneDstMismatch: !!as.timezoneDstMismatch, isTorBrowser: !!as.isTorBrowser,
        },
      };
    })(), 4000));
  }
  if (e?.thumbmark) jobs.push(withTimeout(getFingerprint().then((h: any) => { signals.thumbmark = typeof h === 'string' ? h : h?.thumbmark ?? h?.hash; }), 4000));
  if (e?.fingerprintjs) jobs.push(withTimeout(FingerprintJS.load({ monitoring: false }).then((fp) => fp.get()).then((r) => { signals.fingerprintjs = { visitorId: r.visitorId, confidence: r.confidence?.score }; }), 4000));
  if (e?.bloumeidServer) {
    jobs.push(withTimeout((async () => {
      const r: any = await new BloumeID({ apiKey: e.bloumeidServer!.publicKey, endpoint: e.bloumeidServer!.endpoint } as any).get({ tag: { flow: action } } as any);
      signals.bloumeidRequestId = r?.requestId;
      if (r?.sealedResult) signals.bloumeidSealed = r.sealedResult;
    })(), 5000));
  }
  if (e?.fingerprintPro) {
    jobs.push(withTimeout((async () => {
      const region = e.fingerprintPro!.region;
      const mod: any = await import(/* @vite-ignore */ `https://fpjscdn.net/v3/${encodeURIComponent(e.fingerprintPro!.publicKey)}${region && region !== 'us' ? `?region=${region}` : ''}`);
      const fp = await mod.load({ region });
      const r = await fp.get({ tag: { flow: action } });
      signals.fpProRequestId = r?.requestId;
    })(), 6000));
  }
  await Promise.all(jobs);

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
