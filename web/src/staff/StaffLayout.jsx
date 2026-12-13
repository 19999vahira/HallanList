import { Navigate, Outlet, useLocation } from 'react-router-dom';
import { LegacyContext } from '../legacy/context';
import { staffPortal } from '../legacy/portals';
import { useLegacyPortal } from '../legacy/useLegacyPortal';
import { STAFF_PUBLIC_PATHS } from './paths';

export default function StaffLayout() {
  const location = useLocation();
  useLegacyPortal(staffPortal);
  const token = localStorage.getItem('hallanStaffToken');
  if (!token && !STAFF_PUBLIC_PATHS.has(location.pathname)) return <Navigate to="/staff" replace />;
  return (
    <LegacyContext.Provider value={staffPortal}>
      <Outlet />
    </LegacyContext.Provider>
  );
}
