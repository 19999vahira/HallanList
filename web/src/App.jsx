import { Route, Routes } from 'react-router-dom';
import HomePage from './pages/HomePage';
import NotFoundPage from './pages/NotFoundPage';
import PickingLayout from './picking/PickingLayout';
import StaffLayout from './staff/StaffLayout';
import ManagementLayout from './management/ManagementLayout';
import RotaLoginPage from './rota/RotaLoginPage';
import RotaClockPage from './rota/RotaClockPage';
import RotaScheduleLayout, { RotaTab } from './rota/RotaScheduleLayout';
import TimesheetPage from './timesheet/TimesheetPage';
import { pickingRoutes } from './picking/registry.jsx';
import ScanGoodsApp from './scangoods/ScanGoodsApp';
import { staffRoutes } from './staff/registry.jsx';
import { managementRoutes } from './management/registry.jsx';

function routePath(path) {
  return path.replace(/^\//, '');
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<HomePage />} />
      <Route path="/scangoods" element={<ScanGoodsApp />} />
      <Route path="/scangoods/session/:sessionId" element={<ScanGoodsApp />} />
      <Route path="/timesheet" element={<TimesheetPage />} />
      <Route path="/rota" element={<RotaLoginPage />} />
      <Route path="/rota/clock" element={<RotaClockPage />} />
      <Route path="/rota/schedule" element={<RotaScheduleLayout />}>
        <Route index element={<RotaTab tab="schedule" />} />
        <Route path="employees" element={<RotaTab tab="employees" />} />
        <Route path="shifts" element={<RotaTab tab="shifts" />} />
        <Route path="timesheet" element={<RotaTab tab="timesheet" />} />
        <Route path="timesheet/detail" element={<RotaTab tab="ts-detail" />} />
        <Route path="analytics" element={<RotaTab tab="analytics" />} />
        <Route path="access" element={<RotaTab tab="access" />} />
      </Route>
      <Route element={<StaffLayout />}>
        {staffRoutes.map(({ path, Page }) => (
          <Route key={path} path={routePath(path)} element={<Page />} />
        ))}
      </Route>
      <Route element={<ManagementLayout />}>
        {managementRoutes.map(({ path, Page }) => (
          <Route key={path} path={routePath(path)} element={<Page />} />
        ))}
      </Route>
      <Route element={<PickingLayout />}>
        {pickingRoutes.map(({ path, Page }) => (
          <Route key={path} path={routePath(path)} element={<Page />} />
        ))}
      </Route>
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}
