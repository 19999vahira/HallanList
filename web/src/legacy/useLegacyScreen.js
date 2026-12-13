import { useContext, useLayoutEffect } from 'react';
import { LegacyContext } from './context';

export function useLegacyScreen(viewId) {
  const portal = useContext(LegacyContext);
  useLayoutEffect(() => {
    if (portal) portal.present(viewId, true);
  }, [portal, viewId]);
}
