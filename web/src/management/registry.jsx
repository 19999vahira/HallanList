import ManagementLoginPage from './screens/login.jsx';
import ManagementZonesPage from './screens/zones.jsx';
import ManagementLocationsPage from './screens/locations.jsx';
import ManagementUsersPage from './screens/users.jsx';

export const managementRoutes = [
  { path: '/management', viewId: 'view-login', Page: ManagementLoginPage },
  { path: '/management/zones', viewId: 'view-zones', Page: ManagementZonesPage },
  { path: '/management/locations', viewId: 'view-locations', Page: ManagementLocationsPage },
  { path: '/management/users', viewId: 'view-users', Page: ManagementUsersPage },
];
