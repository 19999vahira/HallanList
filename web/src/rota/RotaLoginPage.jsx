import { useEffect } from 'react';
import { rotaLoginPortal } from '../legacy/portals';

export default function RotaLoginPage() {
  useEffect(() => {
    document.title = 'Log in — Hallan Rota';
    rotaLoginPortal.show();
    rotaLoginPortal.ensure().catch((err) => console.error(err));
    return () => rotaLoginPortal.hide();
  }, []);
  return null;
}
