import { BadRequestException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { createHash, randomBytes, randomUUID } from 'crypto';
// @bloume/id expose « ./server » via le champ exports (non lu par la résolution TypeScript « node ») : require typé à la main.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { BloumeIDServer } = require('@bloume/id/server') as { BloumeIDServer: new (c: { secretKey: string; endpoint?: string; timeoutMs?: number }) => { verifyRequest(id: string): Promise<any>; unsealResult(s: string): any } };
import { CollectDto, CheckDto } from './security.dto';
import { Action, Decision, DEFAULT_SETTINGS, Device, SECRET_KEYS, SecurityEvent, SecuritySettings, StoreService } from './store.service';
import { own, safeKey, stripTrailingSlashes } from '../common/own';

const MASK = '••••••••';
const TOKEN_TTL_MS = 10 * 60_000;
const MAX_TOKENS = 20_000;
const MAX_EVENTS = 20_000;
const DAY = 86_400_000;

export interface Assessment {
  score: number;
  reasons: string[];
  device_id: string | null;
  hw: string | null;
  engines: string[];
  browser: string;
}
interface PendingToken extends Assessment { action: Action; at: number }

const clean = (s: unknown, max = 200) => String(s ?? '').replace(/[^\x20-\x7E]/g, '').slice(0, max);
const hex = (s: unknown) => (/^[a-zA-Z0-9_-]{6,128}$/.test(String(s ?? '')) ? String(s) : null);

@Injectable()
export class SecurityService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(SecurityService.name);
  private readonly tokens = new Map<string, PendingToken>();
  private timer: NodeJS.Timeout | null = null;

  constructor(private readonly store: StoreService) {}

  onModuleInit() { this.timer = setInterval(() => this.prune(), 60_000); }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  get s(): SecuritySettings { return this.store.data.settings; }

  // ─── Configuration publique (SDK) et panel ──────────────────────────────────

  /** Ce que le navigateur a besoin de savoir : aucun secret. */
  publicConfig() {
    const s = this.s;
    return {
      engines: {
        bloumeid: s.engineBloumeid,
        thumbmark: s.engineThumbmark,
        fingerprintjs: s.engineFingerprintjs,
        bloumeidServer: s.bloumeidServerEnabled && s.bloumeidEndpoint && s.bloumeidPublicKey ? { endpoint: `${stripTrailingSlashes(s.bloumeidEndpoint)}/api/v1/fingerprint`, publicKey: s.bloumeidPublicKey } : null,
        fingerprintPro: s.fpProEnabled && s.fpProPublicKey ? { publicKey: s.fpProPublicKey, region: s.fpProRegion } : null,
      },
      badge: s.showBadge,
    };
  }

  /** Pour le panel (X-Panel-Key) : actions protégées + origines à autoriser dans sa CSP. */
  panelConfig() {
    const s = this.s;
    const script: string[] = [];
    const connect: string[] = [];
    if (s.bloumeidServerEnabled && s.bloumeidEndpoint) {
      try { connect.push(new URL(s.bloumeidEndpoint).origin); } catch { /* URL invalide : ignorée */ }
    }
    if (s.fpProEnabled && s.fpProPublicKey) {
      script.push('https://fpjscdn.net');
      connect.push('https://fpjscdn.net', 'https://*.fpjs.io', 'https://api.fpjs.io');
    }
    return {
      protect: { login: s.protectLogin, register: s.protectRegister, forgot: s.protectForgot },
      badge: s.showBadge, failOpen: s.failOpen, csp: { script, connect },
    };
  }

  // ─── Collecte (navigateur) ──────────────────────────────────────────────────

  /** Le SDK envoie ses signaux : on calcule le risque, on vérifie côté serveur (BloumeID / Fingerprint.com) et on rend un jeton à usage unique. */
  async collect(dto: CollectDto): Promise<{ token: string; assessment?: Assessment }> {
    if (this.tokens.size >= MAX_TOKENS) this.prune(true);
    const a = await this.assess(dto);
    const token = randomBytes(24).toString('base64url');
    this.tokens.set(token, { ...a, action: dto.action as Action, at: Date.now() });
    // Le détail n'est renvoyé qu'au test volontaire (page « Tester mon navigateur ») : un jeton « test » ne vaut pour aucune autre action.
    return dto.action === 'test' ? { token, assessment: a } : { token };
  }

  private async assess(dto: CollectDto): Promise<Assessment> {
    const s = this.s;
    const sig = dto.signals ?? {};
    const reasons: string[] = [];
    let score = 0;
    const add = (n: number, r: string) => { score += n; if (!reasons.includes(r)) reasons.push(r); };
    const engines: string[] = [];

    // BloumeID (local) : 104 signaux + sondes anti-spoof / anti-bot (même famille de tests de « mensonges » que CreepJS).
    const b = sig.bloumeid as any;
    const fullHash = hex(b?.fullHash);
    const hw = hex(b?.hardwareHash);
    if (fullHash) {
      engines.push('bloumeid');
      const as = b?.antiSpoof ?? {};
      if (as.isBot || as.webdriver || (Array.isArray(as.automationArtifacts) && as.automationArtifacts.length)) add(s.blockBots ? 80 : 30, 'BOT');
      if (as.isSpoofed || as.prototypeTampered || (Array.isArray(as.tamperedFunctions) && as.tamperedFunctions.length) || as.stackEngineMismatch) add(s.blockTampering ? 45 : 15, 'TAMPERING');
      if (as.canvasNoiseDetected || as.audioNoiseDetected) add(10, 'ANTI_FINGERPRINT');
      if (as.isVirtualMachine) add(10, 'VIRTUAL_MACHINE');
      if (as.isTorBrowser) add(s.blockVpn ? 40 : 10, 'TOR');
      if (as.timezoneDstMismatch) add(10, 'TIMEZONE_MISMATCH');
      if (as.isIncognito) reasons.push('INCOGNITO');
    }
    const thumb = hex(sig.thumbmark);
    if (thumb) engines.push('thumbmark');
    const fpjs = hex((sig.fingerprintjs as any)?.visitorId);
    if (fpjs) engines.push('fingerprintjs');

    // BloumeID serveur : résultat scellé (déchiffré localement) ou vérification par requestId.
    if (s.bloumeidServerEnabled && s.bloumeidSecretKey) {
      const v = await this.verifyBloumeid(clean(sig.bloumeidRequestId, 100), typeof sig.bloumeidSealed === 'string' ? sig.bloumeidSealed.slice(0, 20_000) : '');
      if (v) {
        engines.push('bloumeid-server');
        if (v.dangerLevel > 0) add(Math.min(80, v.dangerLevel * 20), `DANGER_LEVEL_${v.dangerLevel}`);
        if (v.flags?.isBot) add(s.blockBots ? 80 : 30, 'BOT');
        if (v.flags?.isSpoofed) add(s.blockTampering ? 45 : 15, 'TAMPERING');
        for (const [k, r] of [['isVpn', 'VPN'], ['isTor', 'TOR'], ['isProxy', 'PROXY'], ['isDatacenter', 'DATACENTER']] as const) if (v.flags?.[k]) add(s.blockVpn ? 40 : 10, r);
      } else {
        add(20, 'BLOUMEID_UNVERIFIED');
      }
    }
    // Fingerprint.com (Pro) : vérification côté serveur par la Server API.
    if (s.fpProEnabled && s.fpProSecretKey) {
      const e = await this.verifyFpPro(clean(sig.fpProRequestId, 100));
      if (e) {
        engines.push('fingerprint-pro');
        const p = e.products ?? {};
        if (p.botd?.data?.bot?.result === 'bad') add(s.blockBots ? 80 : 30, 'BOT');
        if (p.tampering?.data?.result) add(s.blockTampering ? 45 : 15, 'TAMPERING');
        if (p.vpn?.data?.result) add(s.blockVpn ? 40 : 10, 'VPN');
        if (p.tor?.data?.result) add(s.blockVpn ? 40 : 10, 'TOR');
        if (p.proxy?.data?.result) add(s.blockVpn ? 40 : 10, 'PROXY');
      } else {
        add(20, 'FINGERPRINT_PRO_UNVERIFIED');
      }
    }
    if (!engines.length) add(40, 'NO_SIGNALS');

    const deviceId = fullHash ?? fpjs ?? thumb ?? null;
    const browser = clean(sig.browser, 120);
    return { score: Math.min(100, score), reasons, device_id: deviceId ? createHash('sha256').update(deviceId).digest('hex').slice(0, 32) : null, hw: hw ? createHash('sha256').update(hw).digest('hex').slice(0, 32) : null, engines, browser };
  }

  private async verifyBloumeid(requestId: string, sealed: string) {
    try {
      const srv = new BloumeIDServer({ secretKey: this.s.bloumeidSecretKey, endpoint: stripTrailingSlashes(this.s.bloumeidEndpoint), timeoutMs: 3000 });
      if (sealed) return srv.unsealResult(sealed);
      if (requestId) return await srv.verifyRequest(requestId);
    } catch (e: any) {
      this.logger.warn(`Vérification BloumeID impossible : ${e?.message ?? e}`);
    }
    return null;
  }

  private async verifyFpPro(requestId: string): Promise<any> {
    if (!requestId) return null;
    const host = this.s.fpProRegion === 'us' ? 'api.fpjs.io' : `${this.s.fpProRegion}.api.fpjs.io`;
    try {
      const res = await fetch(`https://${host}/events/${encodeURIComponent(requestId)}`, { headers: { 'Auth-API-Key': this.s.fpProSecretKey }, signal: AbortSignal.timeout(3000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (e: any) {
      this.logger.warn(`Vérification Fingerprint.com impossible : ${e?.message ?? e}`);
      return null;
    }
  }

  // ─── Décision (appelée par le panel) ────────────────────────────────────────

  check(dto: CheckDto): { decision: Decision; score: number; reasons: string[]; event_id: string } {
    const s = this.s;
    const action = dto.action as Action;
    const protectedAction = action === 'login' ? s.protectLogin : action === 'register' ? s.protectRegister : action === 'forgot' ? s.protectForgot : false;
    const ip = clean(dto.ip, 60);
    const email = clean(dto.email, 200).toLowerCase();
    const userId = dto.user_id ? clean(dto.user_id, 100) : null;

    let a: Assessment = { score: 0, reasons: [], device_id: null, hw: null, engines: [], browser: '' };
    const t = dto.token ? this.tokens.get(dto.token) : undefined;
    if (dto.token) this.tokens.delete(dto.token); // usage unique
    if (!t || Date.now() - t.at > TOKEN_TTL_MS) {
      a.reasons.push(dto.token ? 'TOKEN_EXPIRED' : 'NO_TOKEN');
      a.score = s.requireToken ? 100 : 30;
    } else {
      a = { ...t, reasons: [...t.reasons] };
      if (t.action !== action) { a.reasons.push('ACTION_MISMATCH'); a.score = Math.min(100, a.score + 50); }
    }

    const dev = a.device_id ? own(this.store.data.devices, a.device_id) : undefined;
    if (dev?.banned) { a.reasons.push('BANNED_DEVICE'); a.score = 100; }
    if (action === 'register' && dev) {
      const accounts = Object.keys(dev.accounts).length;
      if (s.maxAccountsPerDevice > 0 && accounts >= s.maxAccountsPerDevice) { a.reasons.push('TOO_MANY_ACCOUNTS'); a.score = Math.min(100, a.score + 80); }
      const recent = dev.signups.filter((x) => Date.now() - Date.parse(x) < DAY).length;
      if (s.maxSignupsPerDeviceDay > 0 && recent >= s.maxSignupsPerDeviceDay) { a.reasons.push('TOO_MANY_SIGNUPS'); a.score = Math.min(100, a.score + 60); }
    }
    if (action === 'login' && userId && dev && !own(dev.accounts, userId)) a.reasons.push('NEW_DEVICE');
    if (action === 'login' && userId && !dev && a.device_id) a.reasons.push('NEW_DEVICE');

    let would: Decision = a.score >= s.blockThreshold ? 'block' : a.score >= s.flagThreshold ? 'flag' : 'allow';
    if (!protectedAction) { would = 'allow'; a.reasons.push('NOT_PROTECTED'); }
    let decision: Decision = would;
    if (s.mode === 'monitor' && decision === 'block') { decision = 'flag'; a.reasons.push('MONITOR_MODE'); }
    if (decision === 'block' && s.exemptAdmins && dto.role === 'ADMIN') { decision = 'flag'; a.reasons.push('ADMIN_EXEMPT'); }

    const ev: SecurityEvent = {
      id: randomUUID(), at: new Date().toISOString(), action, decision, would, score: a.score, reasons: a.reasons,
      device_id: a.device_id, ip, email, user_id: userId, engines: a.engines, browser: a.browser,
    };
    this.store.data.events.push(ev);
    if (this.store.data.events.length > MAX_EVENTS) this.store.data.events = this.store.data.events.slice(-MAX_EVENTS);
    if (a.device_id) this.touchDevice(a, decision, action, userId, email);
    this.store.persist();
    return { decision, score: a.score, reasons: a.reasons, event_id: ev.id };
  }

  private touchDevice(a: Assessment, decision: Decision, action: Action, userId: string | null, email: string) {
    const now = new Date().toISOString();
    const id = a.device_id as string;
    const d: Device = own(this.store.data.devices, id) ?? { id, hw: a.hw, first_seen: now, last_seen: now, accounts: {}, signups: [], browser: a.browser, banned: false, ban_note: '', max_score: 0, seen: 0 };
    d.last_seen = now;
    d.seen += 1;
    d.max_score = Math.max(d.max_score, a.score);
    if (a.browser) d.browser = a.browser;
    if (a.hw) d.hw = a.hw;
    if (decision !== 'block' && userId) d.accounts[safeKey(userId)] = email;
    if (decision !== 'block' && action === 'register') d.signups = [...d.signups.filter((x) => Date.now() - Date.parse(x) < 7 * DAY), now];
    this.store.data.devices[safeKey(id)] = d;
  }

  /** Inscription réussie : le panel rattache le nouveau compte à l'appareil de l'événement. */
  link(eventId: string, userId: string, email: string): boolean {
    const ev = this.store.data.events.find((e) => e.id === eventId);
    if (!ev) return false;
    ev.user_id = clean(userId, 100);
    ev.email = clean(email, 200).toLowerCase();
    const d = ev.device_id ? own(this.store.data.devices, ev.device_id) : undefined;
    if (d) d.accounts[safeKey(ev.user_id)] = ev.email;
    this.store.persist();
    return true;
  }

  // ─── Administration ─────────────────────────────────────────────────────────

  overview() {
    const now = Date.now();
    const ev = this.store.data.events;
    const last = (ms: number) => ev.filter((e) => now - Date.parse(e.at) < ms);
    const d1 = last(DAY), d7 = last(7 * DAY);
    const count = (list: SecurityEvent[], dec: Decision) => list.filter((e) => e.decision === dec).length;
    const reasons: Record<string, number> = {};
    for (const e of d7) for (const r of e.reasons) reasons[r] = (reasons[r] ?? 0) + 1;
    const days: { d: string; allow: number; flag: number; block: number }[] = [];
    for (let i = 13; i >= 0; i--) {
      const key = new Date(now - i * DAY).toISOString().slice(0, 10);
      const list = ev.filter((e) => e.at.slice(0, 10) === key);
      days.push({ d: key, allow: count(list, 'allow'), flag: count(list, 'flag'), block: count(list, 'block') });
    }
    const devices = Object.values(this.store.data.devices);
    return {
      day: { total: d1.length, allow: count(d1, 'allow'), flag: count(d1, 'flag'), block: count(d1, 'block') },
      week: { total: d7.length, allow: count(d7, 'allow'), flag: count(d7, 'flag'), block: count(d7, 'block') },
      devices: devices.length, banned: devices.filter((d) => d.banned).length,
      reasons: Object.entries(reasons).sort((x, y) => y[1] - x[1]).slice(0, 10).map(([reason, n]) => ({ reason, n })),
      days, mode: this.s.mode, engines: this.publicConfig().engines,
    };
  }

  events(q: { decision?: string; action?: string; q?: string; limit?: number; offset?: number; user_id?: string }) {
    let rows = [...this.store.data.events].reverse();
    if (q.user_id) rows = rows.filter((e) => e.user_id === q.user_id);
    if (q.decision && q.decision !== 'all') rows = rows.filter((e) => e.decision === q.decision);
    if (q.action && q.action !== 'all') rows = rows.filter((e) => e.action === q.action);
    const n = (q.q ?? '').toLowerCase().trim();
    if (n) rows = rows.filter((e) => `${e.email} ${e.ip} ${e.device_id ?? ''} ${e.reasons.join(' ')}`.toLowerCase().includes(n));
    const limit = Math.min(100, Math.max(1, q.limit ?? 25)), offset = Math.max(0, q.offset ?? 0);
    return { total: rows.length, limit, offset, events: rows.slice(offset, offset + limit) };
  }

  devices(q: { q?: string; banned?: boolean; limit?: number; offset?: number }) {
    let rows = Object.values(this.store.data.devices);
    if (q.banned) rows = rows.filter((d) => d.banned);
    const n = (q.q ?? '').toLowerCase().trim();
    if (n) rows = rows.filter((d) => `${d.id} ${d.browser} ${Object.values(d.accounts).join(' ')}`.toLowerCase().includes(n));
    rows.sort((x, y) => Date.parse(y.last_seen) - Date.parse(x.last_seen));
    const limit = Math.min(100, Math.max(1, q.limit ?? 25)), offset = Math.max(0, q.offset ?? 0);
    return { total: rows.length, limit, offset, devices: rows.slice(offset, offset + limit).map((d) => ({ ...d, accounts: Object.entries(d.accounts).map(([id, email]) => ({ id, email })), signups: d.signups.length })) };
  }

  ban(id: string, banned: boolean, note?: string) {
    const d = own(this.store.data.devices, id);
    if (!d) throw new NotFoundException('DEVICE_NOT_FOUND');
    d.banned = banned;
    d.ban_note = banned ? clean(note ?? '', 200) : '';
    this.store.persistNow();
    return d;
  }

  /** Appareils vus sur MON compte (page utilisateur). */
  myDevices(userId: string) {
    return Object.values(this.store.data.devices)
      .filter((d) => own(d.accounts, userId))
      .sort((x, y) => Date.parse(y.last_seen) - Date.parse(x.last_seen))
      .map((d) => ({ id: d.id.slice(0, 8), browser: d.browser, first_seen: d.first_seen, last_seen: d.last_seen, seen: d.seen }));
  }

  // ─── Réglages (édités depuis le panel) ──────────────────────────────────────

  settingsMasked(): SecuritySettings {
    const s: any = { ...this.s };
    for (const k of SECRET_KEYS) if (s[k]) s[k] = MASK;
    return s;
  }

  reveal(key: string): string {
    if (!SECRET_KEYS.includes(key as keyof SecuritySettings)) throw new BadRequestException('KEY');
    return String(this.s[key as keyof SecuritySettings] ?? '');
  }

  updateSettings(dto: Partial<SecuritySettings>): SecuritySettings {
    const next: any = { ...this.s };
    for (const [k, def] of Object.entries(DEFAULT_SETTINGS)) {
      const v = (dto as any)[k];
      if (v === undefined) continue;
      if (typeof def === 'boolean') next[k] = !!v;
      else if (typeof def === 'number') next[k] = Math.max(0, Math.min(k.endsWith('Threshold') ? 100 : 10_000, Math.round(Number(v) || 0)));
      else if (SECRET_KEYS.includes(k as keyof SecuritySettings)) { if (v !== MASK) next[k] = clean(v, 300); }
      else next[k] = clean(v, 300);
    }
    if (!['monitor', 'enforce'].includes(next.mode)) next.mode = 'enforce';
    if (!['eu', 'us', 'ap'].includes(next.fpProRegion)) next.fpProRegion = 'eu';
    if (next.bloumeidEndpoint && !/^https?:\/\/[^\s]+$/.test(next.bloumeidEndpoint)) throw new BadRequestException('BLOUMEID_ENDPOINT');
    if (next.flagThreshold > next.blockThreshold) next.flagThreshold = next.blockThreshold;
    next.retentionDays = Math.max(1, Math.min(365, next.retentionDays || 30));
    this.store.data.settings = next;
    this.store.persistNow();
    return this.settingsMasked();
  }

  private prune(force = false) {
    const now = Date.now();
    for (const [k, v] of this.tokens) if (force || now - v.at > TOKEN_TTL_MS) this.tokens.delete(k);
    const limit = now - this.s.retentionDays * DAY;
    const before = this.store.data.events.length;
    this.store.data.events = this.store.data.events.filter((e) => Date.parse(e.at) >= limit);
    if (this.store.data.events.length !== before) this.store.persist();
  }
}
