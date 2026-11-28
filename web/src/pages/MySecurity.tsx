import { useAddon } from '../context';
import { useT } from '../i18n';
import { useFetch } from '../lib/api';
import { fmtDateTime, timeAgo } from '../lib/format';
import { Icon } from '../components/icons';
import { Badge, Card, Empty, ErrorBox, PageSkeleton } from '../components/ui';
import TestBrowser from './TestBrowser';
import { Promo } from './Promo';

interface Me {
  admin: boolean;
  devices: { id: string; browser: string; first_seen: string; last_seen: string; seen: number }[];
  events: { at: string; action: string; decision: 'allow' | 'flag' | 'block'; browser: string; ip: string }[];
}
export const DEC_TONE = { allow: 'good', flag: 'warn', block: 'bad' } as const;

/** Espace utilisateur : mes appareils, mes dernières connexions, test du navigateur. */
export default function MySecurity() {
  const { token, lang } = useAddon();
  const t = useT();
  const me = useFetch<Me>(token ? 'me' : null);
  if (!token) return <div className="page"><Empty icon="key" title={t('noToken')} text={t('noTokenText')} /></div>;
  if (me.loading && !me.data) return <div className="page"><PageSkeleton rows={3} /></div>;
  if (me.error && !me.data) return <div className="page"><ErrorBox message={me.error} onRetry={me.reload} /></div>;
  const d = me.data!;
  return (
    <div className="page stack">
      <div className="page-head"><div><h1 className="page-title">{t('myTitle')}</h1><p className="page-sub">{t('mySub')}</p></div></div>
      <Card flush title={<span className="row gap-2"><Icon name="cpu" size={16} />{t('myDevices')}</span>}>
        {d.devices.length === 0 ? <Empty icon="fingerprint" title={t('noDevices')} text={t('noDevicesText')} /> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>{t('colDevice')}</th><th>{t('colFirst')}</th><th>{t('colLast')}</th><th className="num">{t('colSeen')}</th></tr></thead>
            <tbody>{d.devices.map((x) => <tr key={x.id}><td><b>{x.browser || t('unknownDevice')}</b> <span className="mono text-muted">{x.id}</span></td><td className="text-muted">{fmtDateTime(x.first_seen, lang)}</td><td>{timeAgo(x.last_seen, lang)}</td><td className="num">{x.seen}</td></tr>)}</tbody>
          </table></div>
        )}
      </Card>
      {d.events.length > 0 && (
        <Card flush title={t('recent')}>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>{t('colWhen')}</th><th>{t('colAction')}</th><th>{t('colDevice')}</th><th>{t('colIp')}</th><th>{t('colResult')}</th></tr></thead>
            <tbody>{d.events.map((e, i) => <tr key={i}><td className="text-muted">{fmtDateTime(e.at, lang)}</td><td>{t(`act.${e.action}`)}</td><td>{e.browser}</td><td className="mono">{e.ip}</td><td><Badge tone={DEC_TONE[e.decision]}>{t(`dec.${e.decision}`)}</Badge></td></tr>)}</tbody>
          </table></div>
        </Card>
      )}
      <TestBrowser />
      <Promo />
    </div>
  );
}
