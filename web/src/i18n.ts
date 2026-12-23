import { useCallback } from 'react';
import { useAddon } from './context';

type Dict = Record<string, string>;

const fr: Dict = {
  'notConfigured': 'BloumeID n’est pas connecté : rien n’est protégé. Installez votre instance, créez un site, puis saisissez l’URL et les deux clés dans Paramètres → Extensions → Sécurité. Code source :',
  'notVerified': 'Clés saisies mais pas encore vérifiées : rien n’est bloqué pour l’instant. Ouvrez l’onglet « Tester mon navigateur » et lancez le test.',
  'connTitle': 'Connexion BloumeID',
  'connServer': 'Instance',
  'connKeys': 'Clés',
  'connSet': 'Saisies',
  'connMissing': 'Manquantes',
  'connCheck': 'Vérification',
  'connVerified': 'Réussie',
  'connPending': 'En attente',
  'r.NOT_CONFIGURED': 'BloumeID non connecté',
  'r.NOT_VERIFIED_YET': 'Clés pas encore vérifiées',
  'r.BLOUMEID_UNREACHABLE': 'BloumeID injoignable',
  'r.REPLAY': 'Résultat rejoué',
  'r.BLOUMEID_RULE': 'Règle BloumeID',
  'ui.retry': 'Réessayer', 'ui.cancel': 'Annuler', 'ui.confirm': 'Confirmer', 'ui.close': 'Fermer', 'ui.prev': 'Précédent', 'ui.next': 'Suivant',
  'ui.pageOf': 'Page {page} / {pages} — {total} résultats', 'ui.copy': 'Copier', 'ui.copied': 'Copié', 'ui.refresh': 'Actualiser', 'ui.loading': 'Chargement…',
  noToken: 'Connexion requise', noTokenText: 'Ouvrez cette page depuis le panel.', noAdmin: 'Accès réservé aux administrateurs', noAdminText: 'Cette page est réservée aux administrateurs.',
  all: 'Tous', save: 'Enregistrer',

  // Utilisateur
  myTitle: 'Sécurité du compte', mySub: 'Les appareils qui se sont connectés à votre compte, et les dernières connexions.',
  myDevices: 'Mes appareils', noDevices: 'Aucun appareil enregistré', noDevicesText: 'Vos appareils apparaîtront ici après votre prochaine connexion.',
  colDevice: 'Appareil', colFirst: 'Première fois', colLast: 'Dernière fois', colSeen: 'Connexions', recent: 'Dernières activités', colWhen: 'Date', colAction: 'Action', colResult: 'Résultat', colIp: 'IP',
  unknownDevice: 'Appareil sans empreinte',

  // Test
  testTitle: 'Tester mon navigateur', testSub: 'Identifie ce navigateur avec votre instance BloumeID, comme au moment d’une connexion, et affiche l’analyse.', testRun: 'Lancer le test', testRunning: 'Analyse en cours…',
  testScore: 'Score de risque', testEngines: 'Vérifié par', testDevice: 'Identifiant d’appareil', testReasons: 'Signaux', testNone: 'Aucun signal suspect.', testFailed: 'Le test a échoué : {e}',
  testCreep: 'Pour aller plus loin, comparez avec CreepJS (outil de recherche open source) :',

  // Admin
  adminTitle: 'Sécurité — BloumeID', adminSub: 'Empreintes d’appareil et détection des robots sur la connexion, l’inscription et le mot de passe oublié.',
  settingsHint: 'Réglages : Paramètres → Extensions → Sécurité (dans le panel).',
  tabOverview: 'Aperçu', tabEvents: 'Événements', tabDevices: 'Appareils', tabTest: 'Tester',
  stDay: 'Vérifications (24 h)', stBlocked: 'Bloquées (24 h)', stFlagged: 'Signalées (24 h)', stDevices: 'Appareils connus', stBanned: 'bannis : {n}',
  mode: 'Mode', 'mode.enforce': 'Protection active', 'mode.monitor': 'Observation seulement',
  modeMonitorHint: 'Mode observation : rien n’est bloqué, les décisions sont seulement journalisées.',
  chartTitle: 'Décisions sur 14 jours', topReasons: 'Signaux les plus fréquents (7 j)', noReasons: 'Aucun signal sur 7 jours.',
  'dec.allow': 'Autorisé', 'dec.flag': 'Signalé', 'dec.block': 'Bloqué',
  'act.login': 'Connexion', 'act.register': 'Inscription', 'act.forgot': 'Mot de passe oublié', 'act.test': 'Test',
  searchEvents: 'Rechercher (e-mail, IP, appareil, signal)…', noEvents: 'Aucun événement', noEventsText: 'Les connexions et inscriptions analysées apparaîtront ici.',
  colScore: 'Score', colEmail: 'Compte', colReasons: 'Signaux', colWould: 'En protection active',
  searchDevices: 'Rechercher (appareil, navigateur, compte)…', bannedOnly: 'Bannis seulement', noDevicesAdmin: 'Aucun appareil', colAccounts: 'Comptes', colMax: 'Score max', colSignups: 'Inscriptions',
  ban: 'Bannir', unban: 'Lever le ban', banned: 'Banni', banNote: 'Raison (facultatif)', banConfirm: 'Bannir cet appareil ?', banConfirmText: 'Il ne pourra plus se connecter ni s’inscrire, quel que soit le compte.', done: 'Enregistré',
  promoTitle: 'Propulsé par BloumeID', promoText: 'BloumeID est la plateforme open source et auto-hébergée d’empreinte d’appareil et d’anti-fraude de Bloume SAS : 104 signaux, anti-spoof, compatible Fingerprint.com.',
  // Signaux
  'r.BOT': 'Robot / automatisation', 'r.TAMPERING': 'Navigateur falsifié', 'r.ANTI_FINGERPRINT': 'Anti-empreinte (bruit)', 'r.VIRTUAL_MACHINE': 'Machine virtuelle', 'r.TOR': 'Tor', 'r.TIMEZONE_MISMATCH': 'Fuseau incohérent',
  'r.INCOGNITO': 'Navigation privée', 'r.VPN': 'VPN', 'r.PROXY': 'Proxy', 'r.DATACENTER': 'Datacenter', 'r.BLOUMEID_UNVERIFIED': 'BloumeID non vérifié', 
  'r.NO_SIGNALS': 'Aucun signal', 'r.TOKEN_EXPIRED': 'Jeton expiré', 'r.NO_TOKEN': 'Sans jeton (script contourné)', 'r.ACTION_MISMATCH': 'Jeton d’une autre action', 'r.BANNED_DEVICE': 'Appareil banni',
  'r.TOO_MANY_ACCOUNTS': 'Trop de comptes sur cet appareil', 'r.TOO_MANY_SIGNUPS': 'Trop d’inscriptions (24 h)', 'r.NEW_DEVICE': 'Nouvel appareil', 'r.NOT_PROTECTED': 'Action non protégée', 'r.MONITOR_MODE': 'Mode observation', 'r.ADMIN_EXEMPT': 'Admin exempté',
  'r.DANGER': 'Niveau de danger {n}',
};

const en: Dict = {
  'notConfigured': 'BloumeID is not connected: nothing is protected. Deploy your instance, create a site, then enter its URL and both keys in Settings → Extensions → Security. Source code:',
  'notVerified': 'Keys entered but not verified yet: nothing is blocked for now. Open the “Test my browser” tab and run the test.',
  'connTitle': 'BloumeID connection',
  'connServer': 'Instance',
  'connKeys': 'Keys',
  'connSet': 'Entered',
  'connMissing': 'Missing',
  'connCheck': 'Verification',
  'connVerified': 'Passed',
  'connPending': 'Pending',
  'r.NOT_CONFIGURED': 'BloumeID not connected',
  'r.NOT_VERIFIED_YET': 'Keys not verified yet',
  'r.BLOUMEID_UNREACHABLE': 'BloumeID unreachable',
  'r.REPLAY': 'Replayed result',
  'r.BLOUMEID_RULE': 'BloumeID rule',
  'ui.retry': 'Retry', 'ui.cancel': 'Cancel', 'ui.confirm': 'Confirm', 'ui.close': 'Close', 'ui.prev': 'Previous', 'ui.next': 'Next',
  'ui.pageOf': 'Page {page} / {pages} — {total} results', 'ui.copy': 'Copy', 'ui.copied': 'Copied', 'ui.refresh': 'Refresh', 'ui.loading': 'Loading…',
  noToken: 'Sign-in required', noTokenText: 'Open this page from the panel.', noAdmin: 'Administrators only', noAdminText: 'This page is reserved for administrators.',
  all: 'All', save: 'Save',

  myTitle: 'Account security', mySub: 'Devices that signed in to your account, and recent sign-ins.',
  myDevices: 'My devices', noDevices: 'No device yet', noDevicesText: 'Your devices will show up here after your next sign-in.',
  colDevice: 'Device', colFirst: 'First seen', colLast: 'Last seen', colSeen: 'Sign-ins', recent: 'Recent activity', colWhen: 'Date', colAction: 'Action', colResult: 'Result', colIp: 'IP',
  unknownDevice: 'Device without fingerprint',

  testTitle: 'Test my browser', testSub: 'Identifies this browser with your BloumeID instance, exactly like at sign-in, and shows the analysis.', testRun: 'Run the test', testRunning: 'Analysing…',
  testScore: 'Risk score', testEngines: 'Verified by', testDevice: 'Device ID', testReasons: 'Signals', testNone: 'No suspicious signal.', testFailed: 'Test failed: {e}',
  testCreep: 'To go further, compare with CreepJS (open-source research tool):',

  adminTitle: 'Security — BloumeID', adminSub: 'Device fingerprints and bot detection on sign-in, sign-up and password reset.',
  settingsHint: 'Settings: Settings → Extensions → Security (in the panel).',
  tabOverview: 'Overview', tabEvents: 'Events', tabDevices: 'Devices', tabTest: 'Test',
  stDay: 'Checks (24 h)', stBlocked: 'Blocked (24 h)', stFlagged: 'Flagged (24 h)', stDevices: 'Known devices', stBanned: 'banned: {n}',
  mode: 'Mode', 'mode.enforce': 'Active protection', 'mode.monitor': 'Monitor only',
  modeMonitorHint: 'Monitor mode: nothing is blocked, decisions are only logged.',
  chartTitle: 'Decisions over 14 days', topReasons: 'Most frequent signals (7 d)', noReasons: 'No signal over 7 days.',
  'dec.allow': 'Allowed', 'dec.flag': 'Flagged', 'dec.block': 'Blocked',
  'act.login': 'Sign-in', 'act.register': 'Sign-up', 'act.forgot': 'Password reset', 'act.test': 'Test',
  searchEvents: 'Search (e-mail, IP, device, signal)…', noEvents: 'No events', noEventsText: 'Analysed sign-ins and sign-ups will show up here.',
  colScore: 'Score', colEmail: 'Account', colReasons: 'Signals', colWould: 'With active protection',
  searchDevices: 'Search (device, browser, account)…', bannedOnly: 'Banned only', noDevicesAdmin: 'No devices', colAccounts: 'Accounts', colMax: 'Max score', colSignups: 'Sign-ups',
  ban: 'Ban', unban: 'Lift ban', banned: 'Banned', banNote: 'Reason (optional)', banConfirm: 'Ban this device?', banConfirmText: 'It will no longer be able to sign in or sign up, whatever the account.', done: 'Saved',
  promoTitle: 'Powered by BloumeID', promoText: 'BloumeID is Bloume SAS’s open-source, self-hosted device fingerprinting and anti-fraud platform: 104 signals, anti-spoofing, Fingerprint.com compatible.',
  'r.BOT': 'Bot / automation', 'r.TAMPERING': 'Tampered browser', 'r.ANTI_FINGERPRINT': 'Anti-fingerprinting (noise)', 'r.VIRTUAL_MACHINE': 'Virtual machine', 'r.TOR': 'Tor', 'r.TIMEZONE_MISMATCH': 'Inconsistent time zone',
  'r.INCOGNITO': 'Private browsing', 'r.VPN': 'VPN', 'r.PROXY': 'Proxy', 'r.DATACENTER': 'Datacenter', 'r.BLOUMEID_UNVERIFIED': 'BloumeID not verified', 
  'r.NO_SIGNALS': 'No signal', 'r.TOKEN_EXPIRED': 'Expired token', 'r.NO_TOKEN': 'No token (script bypassed)', 'r.ACTION_MISMATCH': 'Token from another action', 'r.BANNED_DEVICE': 'Banned device',
  'r.TOO_MANY_ACCOUNTS': 'Too many accounts on this device', 'r.TOO_MANY_SIGNUPS': 'Too many sign-ups (24 h)', 'r.NEW_DEVICE': 'New device', 'r.NOT_PROTECTED': 'Action not protected', 'r.MONITOR_MODE': 'Monitor mode', 'r.ADMIN_EXEMPT': 'Admin exempted',
  'r.DANGER': 'Danger level {n}',
};

const DICT: Record<'fr' | 'en', Dict> = { fr, en };
export type Params = Record<string, string | number | null | undefined>;

export function translate(lang: 'fr' | 'en', key: string, params: Params = {}): string {
  const tpl = DICT[lang][key] ?? DICT.fr[key] ?? key;
  return tpl.replace(/\{(\w+)\}/g, (_m, name: string) => (params[name] === undefined || params[name] === null ? '' : String(params[name])));
}

export function useT() {
  const { lang } = useAddon();
  return useCallback((key: string, params?: Params) => translate(lang, key, params), [lang]);
}

/** Libellé d'un signal (DANGER_LEVEL_3 → « Niveau de danger 3 »). */
export function reasonText(t: (k: string, p?: Params) => string, r: string): string {
  const m = /^DANGER_LEVEL_(\d+)$/.exec(r);
  if (m) return t('r.DANGER', { n: m[1] });
  const k = `r.${r}`;
  return t(k) !== k ? t(k) : r;
}

export function errText(t: (k: string) => string, e: any): string {
  return String(e?.message ?? e);
}
