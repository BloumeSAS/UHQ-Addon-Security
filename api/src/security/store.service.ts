import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import * as fs from 'fs';
import * as path from 'path';

export type Action = 'login' | 'register' | 'forgot' | 'test';
export type Decision = 'allow' | 'flag' | 'block';

/** Réglages : édités dans le panel (Paramètres → Extensions → Sécurité), jamais dans la page de l'addon. Clés à plat comme Orders. */
export interface SecuritySettings {
  /** monitor = on observe et on journalise sans jamais bloquer ; enforce = on bloque au-delà du seuil. */
  mode: 'monitor' | 'enforce';
  protectLogin: boolean;
  protectRegister: boolean;
  protectForgot: boolean;
  /** Une requête sans jeton de sécurité (script contourné, appel direct de l'API) est considérée comme suspecte. */
  requireToken: boolean;
  /** Addon injoignable depuis le panel : on laisse passer (true) ou on refuse (false). */
  failOpen: boolean;
  /** Les administrateurs ne sont jamais bloqués à la connexion (évite de s'enfermer dehors). */
  exemptAdmins: boolean;
  blockThreshold: number;
  flagThreshold: number;
  blockBots: boolean;
  blockTampering: boolean;
  blockVpn: boolean;
  /** Comptes maximum créés depuis un même appareil (0 = illimité). */
  maxAccountsPerDevice: number;
  /** Inscriptions maximum par appareil sur 24 h (0 = illimité). */
  maxSignupsPerDeviceDay: number;
  /** Badge « Protégé par BloumeID » sous les formulaires. */
  showBadge: boolean;
  retentionDays: number;
  // ── Instance BloumeID (seul moteur, clés obligatoires) ──
  bloumeidEndpoint: string;
  bloumeidPublicKey: string;
  bloumeidSecretKey: string;
}

export const SECRET_KEYS: (keyof SecuritySettings)[] = ['bloumeidSecretKey'];

export const DEFAULT_SETTINGS: SecuritySettings = {
  mode: 'enforce', protectLogin: true, protectRegister: true, protectForgot: true, requireToken: true, failOpen: true, exemptAdmins: true,
  blockThreshold: 70, flagThreshold: 40, blockBots: true, blockTampering: true, blockVpn: false,
  maxAccountsPerDevice: 3, maxSignupsPerDeviceDay: 2, showBadge: true, retentionDays: 30,
  bloumeidEndpoint: '', bloumeidPublicKey: '', bloumeidSecretKey: '',
};

/** Ne garde que les réglages connus (les anciens moteurs et leurs clés sont effacés du fichier). */
export function cleanSettings(raw: unknown): SecuritySettings {
  const src = (raw ?? {}) as Record<string, unknown>;
  const out = { ...DEFAULT_SETTINGS } as unknown as Record<string, unknown>;
  for (const k of Object.keys(DEFAULT_SETTINGS)) if (src[k] !== undefined) out[k] = src[k];
  return out as unknown as SecuritySettings;
}

export interface Device {
  id: string;
  /** Empreinte matérielle BloumeID (même machine, navigateurs différents). */
  hw: string | null;
  first_seen: string;
  last_seen: string;
  /** Comptes vus sur cet appareil : id → e-mail. */
  accounts: Record<string, string>;
  signups: string[];
  browser: string;
  banned: boolean;
  ban_note: string;
  max_score: number;
  seen: number;
}

export interface SecurityEvent {
  id: string;
  at: string;
  action: Action;
  decision: Decision;
  /** Décision qu'aurait prise le mode « enforce » (utile en mode monitor). */
  would: Decision;
  score: number;
  reasons: string[];
  device_id: string | null;
  ip: string;
  email: string;
  user_id: string | null;
  engines: string[];
  browser: string;
}

interface StoreData {
  /** Empreinte des clés BloumeID qui ont réussi au moins une vérification : tant qu'elle manque, rien n'est bloqué. */
  verified: string | null;
  settings: SecuritySettings;
  devices: Record<string, Device>;
  events: SecurityEvent[];
}

/** Persistance JSON atomique (fichier 0600), mise de côté d'un fichier illisible — même mécanique que les autres addons. */
@Injectable()
export class StoreService implements OnModuleInit {
  private readonly logger = new Logger(StoreService.name);
  private readonly dbPath: string;
  data: StoreData = { settings: { ...DEFAULT_SETTINGS }, devices: {}, events: [], verified: null };
  private readOnly = false;
  private timer: NodeJS.Timeout | null = null;

  constructor() {
    const defaultDb = path.resolve(__dirname, '..', '..', '..', 'security-data.json');
    this.dbPath = path.resolve(process.env.DB_PATH ?? defaultDb);
  }

  onModuleInit() {
    try {
      if (fs.existsSync(this.dbPath)) {
        const p = JSON.parse(fs.readFileSync(this.dbPath, 'utf8'));
        this.data = { settings: cleanSettings(p?.settings), devices: p?.devices ?? {}, events: Array.isArray(p?.events) ? p.events : [], verified: typeof p?.verified === 'string' ? p.verified : null };
        this.logger.log(`Données chargées depuis ${this.dbPath}`);
      } else {
        this.persistNow();
      }
    } catch {
      const aside = `${this.dbPath}.corrupt-${Date.now()}`;
      try {
        fs.renameSync(this.dbPath, aside);
        this.logger.error(`${this.dbPath} illisible — conservé sous ${aside} ; démarrage avec des données vides.`);
      } catch {
        this.logger.error(`${this.dbPath} illisible et impossible à mettre de côté — écritures désactivées pour ne rien écraser.`);
        this.readOnly = true;
      }
    }
  }

  restore(d: Partial<StoreData>): void {
    this.data = { settings: cleanSettings(d.settings), devices: d.devices ?? {}, events: Array.isArray(d.events) ? d.events : [], verified: null };
    this.persistNow();
  }

  persist(): void {
    if (this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; this.persistNow(); }, 500);
  }

  persistNow(): void {
    if (this.readOnly) return;
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    const tmp = this.dbPath + '.tmp';
    try {
      fs.writeFileSync(tmp, JSON.stringify(this.data), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmp, this.dbPath);
    } catch (err) {
      this.logger.error('Erreur de persistance :', err);
    }
  }
}
