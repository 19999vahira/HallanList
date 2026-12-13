import { Navigate, Outlet, useLocation } from 'react-router-dom';
import { LegacyContext } from '../legacy/context';
import { managementPortal } from '../legacy/portals';
import { useLegacyPortal } from '../legacy/useLegacyPortal';

export default function ManagementLayout() {
  const location = useLocation();
  useLegacyPortal(managementPortal);
  const token = localStorage.getItem('hallan_mgmt_token');
  if (!token && location.pathname !== '/management') return <Navigate to="/management" replace />;
  return (
    <LegacyContext.Provider value={managementPortal}>
      <Outlet />
    </LegacyContext.Provider>
  );
}
