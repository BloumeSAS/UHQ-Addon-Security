import { useT } from '../i18n';
import { Icon } from '../components/icons';

/** Encart BloumeID (open source, Bloume SAS). */
export function Promo() {
  const t = useT();
  return (
    <div className="promo">
      <div className="promo-icon"><Icon name="fingerprint" size={22} /></div>
      <div className="grow">
        <b>{t('promoTitle')}</b>
        <p className="text-sm text-muted">{t('promoText')}</p>
        <div className="row mt-1">
          <a className="btn btn-outline btn-sm" href="https://github.com/BloumeSAS/BloumeID" target="_blank" rel="noreferrer">GitHub</a>
          <a className="btn btn-outline btn-sm" href="https://www.npmjs.com/package/@bloume/id" target="_blank" rel="noreferrer">npm @bloume/id</a>
          <a className="btn btn-ghost btn-sm" href="https://bloume.fr" target="_blank" rel="noreferrer">bloume.fr</a>
        </div>
      </div>
    </div>
  );
}
