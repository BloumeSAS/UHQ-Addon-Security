import { useState } from 'react';
import { reasonText, useT } from '../i18n';
import { Icon } from '../components/icons';
import { Badge, Card, Notice } from '../components/ui';

interface Assessment { score: number; reasons: string[]; device_id: string | null; engines: string[] }

/** Charge le SDK de l'addon (le même script que les pages de connexion du panel). */
function loadSdk(): Promise<any> {
  const w = window as any;
  if (w.UHQSecurity) return Promise.resolve(w.UHQSecurity);
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = `${import.meta.env.BASE_URL}sdk.js`;
    s.onload = () => resolve(w.UHQSecurity);
    s.onerror = () => reject(new Error('sdk.js'));
    document.head.appendChild(s);
  });
}

/** « Tester mon navigateur » : collecte réelle + analyse (un jeton « test » ne vaut pour aucune autre action). */
export default function TestBrowser() {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<Assessment | null>(null);
  const [err, setErr] = useState('');

  const run = async () => {
    setBusy(true); setErr(''); setRes(null);
    try {
      const sdk = await loadSdk();
      const r = await sdk.collect('test');
      setRes(r.assessment);
    } catch (e: any) {
      setErr(t('testFailed', { e: String(e?.message ?? e) }));
    } finally {
      setBusy(false);
    }
  };

  const tone = !res ? 'muted' : res.score >= 70 ? 'bad' : res.score >= 40 ? 'warn' : 'good';
  return (
    <Card title={<span className="row gap-2"><Icon name="fingerprint" size={16} />{t('testTitle')}</span>} right={<button className="btn btn-primary btn-sm" disabled={busy} onClick={run}><Icon name="zap" size={14} />{busy ? t('testRunning') : t('testRun')}</button>}>
      <div className="stack-sm">
        <p className="text-sm text-muted">{t('testSub')}</p>
        {err && <Notice tone="error">{err}</Notice>}
        {res && (
          <div className="test-result">
            <div className="score-ring" data-tone={tone}><b>{res.score}</b><span>/100</span></div>
            <dl className="kv grow">
              <dt>{t('testScore')}</dt><dd><Badge tone={tone as any}>{res.score}</Badge></dd>
              <dt>{t('testEngines')}</dt><dd className="row gap-1">{res.engines.map((e) => <Badge key={e} tone="info">{e}</Badge>)}</dd>
              <dt>{t('testDevice')}</dt><dd className="mono">{res.device_id ?? '—'}</dd>
              <dt>{t('testReasons')}</dt><dd className="row gap-1">{res.reasons.length ? res.reasons.map((r) => <Badge key={r} tone="warn">{reasonText(t, r)}</Badge>) : <span className="text-muted">{t('testNone')}</span>}</dd>
            </dl>
          </div>
        )}
        <p className="text-xs text-muted">{t('testCreep')} <a href="https://abrahamjuliot.github.io/creepjs/" target="_blank" rel="noreferrer">CreepJS</a></p>
      </div>
    </Card>
  );
}
