import { useEffect } from 'react';
import { rotaClockPortal } from '../legacy/portals';

export default function RotaClockPage() {
  useEffect(() => {
    document.title = 'Time Clock — Hallan Rota';
    rotaClockPortal.show();
    rotaClockPortal.ensure().catch((err) => console.error(err));
    return () => rotaClockPortal.hide();
  }, []);
  return null;
}
