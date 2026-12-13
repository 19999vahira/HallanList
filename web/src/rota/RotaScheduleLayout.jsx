import { useContext, useLayoutEffect } from 'react';
import { Outlet } from 'react-router-dom';
import { LegacyContext } from '../legacy/context';
import { rotaSchedulePortal } from '../legacy/portals';
import { useLegacyPortal } from '../legacy/useLegacyPortal';

export function RotaTab({ tab }) {
  const portal = useContext(LegacyContext);
  useLayoutEffect(() => {
    if (!portal) return;
    portal.whenReady(() => {
      if (portal.consumeStamp && portal.consumeStamp(tab)) return;
      window.__hallanRotaFromRoute = true;
      if (typeof window.activateTab === 'function') window.activateTab(tab);
      window.__hallanRotaFromRoute = false;
    });
  }, [portal, tab]);
  return null;
}

export default function RotaScheduleLayout() {
  useLegacyPortal(rotaSchedulePortal);
  return (
    <LegacyContext.Provider value={rotaSchedulePortal}>
      <Outlet />
    </LegacyContext.Provider>
  );
}
