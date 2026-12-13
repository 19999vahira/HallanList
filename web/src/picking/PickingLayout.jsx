import { Navigate, Outlet, useLocation } from 'react-router-dom';
import { LegacyContext } from '../legacy/context';
import { pickingPortal } from '../legacy/portals';
import { useLegacyPortal } from '../legacy/useLegacyPortal';
import { loadPortalSession } from '../auth/session';
import { PICKING_AUTH_PATHS } from './paths';

function normalise(path) {
  if (path.length > 1 && path.endsWith('/')) return path.slice(0, -1);
  return path;
}

export default function PickingLayout() {
  const location = useLocation();
  const path = normalise(location.pathname);
  useLegacyPortal(pickingPortal);
  const session = loadPortalSession();
  if (!session?.token && !PICKING_AUTH_PATHS.has(path)) return <Navigate to="/login" replace />;
  if (session?.token && path === '/login') return <Navigate to="/picking" replace />;
  return (
    <LegacyContext.Provider value={pickingPortal}>
      <Outlet />
    </LegacyContext.Provider>
  );
}
