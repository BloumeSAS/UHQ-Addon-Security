import { useEffect, useState } from 'react';
import { toast } from 'sonner';
import { useAddon } from '../context';
import { reasonText, useT } from '../i18n';
import { useApi, useDebounced, useFetch } from '../lib/api';
import { fmtDateTime, timeAgo } from '../lib/format';
import { Icon } from '../components/icons';
import { Badge, Card, Empty, ErrorBox, Notice, PageSkeleton, Pagination, SearchInput, Seg, Stat, Tabs, useConfirm } from '../components/ui';
import TestBrowser from './TestBrowser';
import { Promo } from './Promo';
import { DEC_TONE } from './MySecurity';

type Tab = 'overview' | 'events' | 'devices' | 'test';
type Dec = 'allow' | 'flag' | 'block';
interface Overview {
  day: Record<Dec | 'total', number>; week: Record<Dec | 'total', number>; devices: number; banned: number;
  reasons: { reason: string; n: number }[]; days: { d: string; allow: number; flag: number; block: number }[];
  mode: 'monitor' | 'enforce'; bloumeid: { configured: boolean; verified: boolean; endpoint: string };
}
interface Ev { id: string; at: string; action: string; decision: Dec; would: Dec; score: number; reasons: string[]; device_id: string | null; ip: string; email: string; engines: string[]; browser: string }
interface Dev { id: string; first_seen: string; last_seen: string; accounts: { id: string; email: string }[]; signups: number; browser: string; banned: boolean; ban_note: string; max_score: number; seen: number }
const PAGE = 20;

export default function Admin() {
  const { token, role } = useAddon();
  const t = useT();
  const ov = useFetch<Overview>(token && role === 'ADMIN' ? 'admin/overview' : null);
  const [tab, setTab] = useState<Tab>('overview');
  if (!token) return <div className="page"><Empty icon="key" title={t('noToken')} text={t('noTokenText')} /></div>;
  if (role !== 'ADMIN') return <div className="page"><Empty icon="ban" title={t('noAdmin')} text={t('noAdminText')} /></div>;
  if (ov.loading && !ov.data) return <div className="page"><PageSkeleton /></div>;
  if (ov.error && !ov.data) return <div className="page"><ErrorBox message={ov.error} onRetry={ov.reload} /></div>;
  const o = ov.data!;
  return (
    <div className="page stack">
      <div className="page-head">
        <div><h1 className="page-title">{t('adminTitle')}</h1><p className="page-sub">{t('adminSub')}</p></div>
        <Badge tone={o.mode === 'enforce' ? 'good' : 'warn'} icon="shield">{t(`mode.${o.mode}`)}</Badge>
      </div>
      <Notice tone="info" icon="settings">{t('settingsHint')}</Notice>
      {!o.bloumeid.configured && (
        <Notice tone="warn">
          {t('notConfigured')} <a href="https://github.com/BloumeSAS/BloumeID" target="_blank" rel="noreferrer">github.com/BloumeSAS/BloumeID</a>
        </Notice>
      )}
      {o.bloumeid.configured && !o.bloumeid.verified && <Notice tone="warn">{t('notVerified')}</Notice>}
      {o.mode === 'monitor' && <Notice tone="warn">{t('modeMonitorHint')}</Notice>}
      <Tabs<Tab> value={tab} onChange={setTab} tabs={[
        { id: 'overview', label: t('tabOverview'), icon: 'activity' }, { id: 'events', label: t('tabEvents'), icon: 'history', count: o.day.block },
        { id: 'devices', label: t('tabDevices'), icon: 'cpu' }, { id: 'test', label: t('tabTest'), icon: 'fingerprint' },
      ]} />
      {tab === 'overview' && <OverviewTab o={o} />}
      {tab === 'events' && <EventsTab />}
      {tab === 'devices' && <DevicesTab onChanged={ov.reload} />}
      {tab === 'test' && <TestBrowser />}
    </div>
  );
}

function OverviewTab({ o }: { o: Overview }) {
  const t = useT();
  const { lang } = useAddon();
  const max = Math.max(1, ...o.days.map((d) => d.allow + d.flag + d.block));
  return (
    <div className="stack">
      <div className="stat-grid">
        <Stat label={t('stDay')} value={o.day.total} tone="primary" />
        <Stat label={t('stBlocked')} value={o.day.block} tone={o.day.block ? 'bad' : undefined} />
        <Stat label={t('stFlagged')} value={o.day.flag} tone={o.day.flag ? 'warn' : undefined} />
        <Stat label={t('stDevices')} value={o.devices} sub={t('stBanned', { n: o.banned })} />
      </div>
      <div className="two-col">
        <Card title={t('chartTitle')}>
          <div className="bars14">
            {o.days.map((d) => (
              <div key={d.d} className="bar-col" title={`${d.d} — ${t('dec.allow')} ${d.allow} · ${t('dec.flag')} ${d.flag} · ${t('dec.block')} ${d.block}`}>
                <div className="bar-stack">
                  <i className="b-block" style={{ height: `${(d.block / max) * 100}%` }} />
                  <i className="b-flag" style={{ height: `${(d.flag / max) * 100}%` }} />
                  <i className="b-allow" style={{ height: `${(d.allow / max) * 100}%` }} />
                </div>
                <span>{new Date(d.d).toLocaleDateString(lang === 'fr' ? 'fr-FR' : 'en-GB', { day: '2-digit' })}</span>
              </div>
            ))}
          </div>
          <div className="row mt-2 text-xs"><Badge tone="good">{t('dec.allow')}</Badge><Badge tone="warn">{t('dec.flag')}</Badge><Badge tone="bad">{t('dec.block')}</Badge></div>
        </Card>
        <Card title={t('connTitle')}>
          <div className="stack-sm">
            <div className="row-between text-sm"><span>{t('connServer')}</span><span className="mono text-xs">{o.bloumeid.endpoint || '—'}</span></div>
            <div className="row-between text-sm"><span>{t('connKeys')}</span><Badge tone={o.bloumeid.configured ? 'good' : 'muted'}>{o.bloumeid.configured ? t('connSet') : t('connMissing')}</Badge></div>
            <div className="row-between text-sm"><span>{t('connCheck')}</span><Badge tone={o.bloumeid.verified ? 'good' : 'warn'}>{o.bloumeid.verified ? t('connVerified') : t('connPending')}</Badge></div>
          </div>
        </Card>
      </div>
      <Card title={t('topReasons')}>
        {o.reasons.length === 0 ? <p className="text-sm text-muted">{t('noReasons')}</p> : (
          <div className="stack-sm">{o.reasons.map((r) => (
            <div key={r.reason} className="row-between text-sm"><span>{reasonText(t, r.reason)}</span><b>{r.n}</b></div>
          ))}</div>
        )}
      </Card>
      <Promo />
    </div>
  );
}

function EventsTab() {
  const t = useT();
  const { lang } = useAddon();
  const [decision, setDecision] = useState<string>('all');
  const [action, setAction] = useState<string>('all');
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [offset, setOffset] = useState(0);
  useEffect(() => setOffset(0), [decision, action, q]);
  const list = useFetch<{ total: number; events: Ev[] }>(`admin/events?decision=${decision}&action=${action}&limit=${PAGE}&offset=${offset}${q ? `&q=${encodeURIComponent(q)}` : ''}`);
  return (
    <div className="stack-sm">
      <div className="row">
        <Seg<string> value={decision} onChange={setDecision} options={[{ id: 'all', label: t('all') }, { id: 'allow', label: t('dec.allow') }, { id: 'flag', label: t('dec.flag') }, { id: 'block', label: t('dec.block') }]} />
        <Seg<string> value={action} onChange={setAction} options={[{ id: 'all', label: t('all') }, { id: 'login', label: t('act.login') }, { id: 'register', label: t('act.register') }, { id: 'forgot', label: t('act.forgot') }]} />
        <SearchInput value={search} onChange={setSearch} placeholder={t('searchEvents')} />
      </div>
      {list.error && !list.data && <ErrorBox message={list.error} onRetry={list.reload} />}
      {list.data && (list.data.events.length === 0 ? <Card><Empty icon="shield" title={t('noEvents')} text={t('noEventsText')} /></Card> : (
        <Card flush>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>{t('colWhen')}</th><th>{t('colAction')}</th><th>{t('colEmail')}</th><th>{t('colDevice')}</th><th className="num">{t('colScore')}</th><th>{t('colReasons')}</th><th>{t('colResult')}</th></tr></thead>
            <tbody>{list.data.events.map((e) => (
              <tr key={e.id}>
                <td className="text-muted">{fmtDateTime(e.at, lang)}<div className="text-xs mono">{e.ip}</div></td>
                <td>{t(`act.${e.action}`)}</td>
                <td>{e.email || '—'}</td>
                <td>{e.browser || '—'}<div className="text-xs mono text-muted">{e.device_id?.slice(0, 10) ?? '—'}</div></td>
                <td className="num"><b>{e.score}</b></td>
                <td><div className="row gap-1">{e.reasons.slice(0, 4).map((r) => <Badge key={r}>{reasonText(t, r)}</Badge>)}</div></td>
                <td><Badge tone={DEC_TONE[e.decision]}>{t(`dec.${e.decision}`)}</Badge>{e.would !== e.decision && <div className="text-xs text-muted">{t('colWould')} : {t(`dec.${e.would}`)}</div>}</td>
              </tr>
            ))}</tbody>
          </table></div>
          <Pagination total={list.data.total} limit={PAGE} offset={offset} onChange={setOffset} />
        </Card>
      ))}
    </div>
  );
}

function DevicesTab({ onChanged }: { onChanged: () => void }) {
  const t = useT();
  const { lang } = useAddon();
  const api = useApi();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [banned, setBanned] = useState(false);
  const [offset, setOffset] = useState(0);
  useEffect(() => setOffset(0), [q, banned]);
  const list = useFetch<{ total: number; devices: Dev[] }>(`admin/devices?limit=${PAGE}&offset=${offset}${banned ? '&banned=1' : ''}${q ? `&q=${encodeURIComponent(q)}` : ''}`);
  const [confirm, confirmEl] = useConfirm();
  const toggle = async (d: Dev) => {
    if (!d.banned && !(await confirm({ title: t('banConfirm'), message: t('banConfirmText'), confirmLabel: t('ban') }))) return;
    try { await api.post(`admin/devices/${d.id}/ban`, { banned: !d.banned }); toast.success(t('done')); list.reload(); onChanged(); } catch (e: any) { toast.error(String(e?.message ?? e)); }
  };
  return (
    <div className="stack-sm">
      <div className="row">
        <SearchInput value={search} onChange={setSearch} placeholder={t('searchDevices')} />
        <label className="check"><input type="checkbox" checked={banned} onChange={(e) => setBanned(e.target.checked)} />{t('bannedOnly')}</label>
      </div>
      {list.data && (list.data.devices.length === 0 ? <Card><Empty icon="cpu" title={t('noDevicesAdmin')} /></Card> : (
        <Card flush>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>{t('colDevice')}</th><th>{t('colAccounts')}</th><th>{t('colLast')}</th><th className="num">{t('colSeen')}</th><th className="num">{t('colSignups')}</th><th className="num">{t('colMax')}</th><th /></tr></thead>
            <tbody>{list.data.devices.map((d) => (
              <tr key={d.id}>
                <td><b>{d.browser || t('unknownDevice')}</b>{d.banned && <> <Badge tone="bad" icon="ban">{t('banned')}</Badge></>}<div className="text-xs mono text-muted">{d.id.slice(0, 16)}</div></td>
                <td className="text-sm">{d.accounts.map((a) => a.email).join(', ') || '—'}</td>
                <td className="text-muted">{timeAgo(d.last_seen, lang)}</td>
                <td className="num">{d.seen}</td><td className="num">{d.signups}</td><td className="num">{d.max_score}</td>
                <td className="num"><button className={`btn btn-sm ${d.banned ? 'btn-outline' : 'btn-danger'}`} onClick={() => toggle(d)}><Icon name={d.banned ? 'check' : 'ban'} size={13} />{d.banned ? t('unban') : t('ban')}</button></td>
              </tr>
            ))}</tbody>
          </table></div>
          <Pagination total={list.data.total} limit={PAGE} offset={offset} onChange={setOffset} />
        </Card>
      ))}
      {confirmEl}
    </div>
  );
}
