import { createLegacyPortal } from './createLegacyPortal';
import { pathForView } from '../picking/paths';
import { staffPathForView } from '../staff/paths';
import { managementPathForView } from '../management/paths';
import {
  patchPickingScript,
  patchStaffScript,
  patchManagementScript,
  patchRotaScheduleScript,
  presentPickingChrome,
} from './patches';

export function rotaTabPath(tab) {
  if (tab === 'schedule') return '/rota/schedule';
  if (tab === 'ts-detail') return '/rota/schedule/timesheet/detail';
  return '/rota/schedule/' + tab;
}

export const pickingPortal = createLegacyPortal({
  id: 'picking',
  kind: 'views',
  htmlUrl: '/picking-sheets/index.html',
  pathForId: pathForView,
  patchScript: patchPickingScript,
  onPresent: presentPickingChrome,
  onReady() {
    if (typeof window.renderHomeTiles === 'function') window.renderHomeTiles();
    if (typeof window.refreshPortalGrants === 'function') window.refreshPortalGrants();
  },
});

export const staffPortal = createLegacyPortal({
  id: 'staff',
  kind: 'views',
  htmlUrl: '/staff-portal/index.html',
  pathForId: staffPathForView,
  patchScript: patchStaffScript,
});

export const managementPortal = createLegacyPortal({
  id: 'management',
  kind: 'views',
  htmlUrl: '/_legacy/management/index.html',
  pathForId: managementPathForView,
  patchScript: patchManagementScript,
});

export const rotaLoginPortal = createLegacyPortal({
  id: 'rota-login',
  kind: 'document',
  htmlUrl: '/_legacy/rota/index.html',
  pathForId: () => '/rota',
});

export const rotaClockPortal = createLegacyPortal({
  id: 'rota-clock',
  kind: 'document',
  htmlUrl: '/_legacy/rota/clockin.html',
  pathForId: () => '/rota/clock',
});

export const rotaSchedulePortal = createLegacyPortal({
  id: 'rota-schedule',
  kind: 'document',
  htmlUrl: '/_legacy/rota/schedule.html',
  pathForId: () => '/rota/schedule',
  patchScript: patchRotaScheduleScript,
  beforeScripts() {
    window.__hallanRotaTab = (tab) => {
      rotaSchedulePortal.markNavigated(tab);
      rotaSchedulePortal.go(rotaTabPath(tab));
    };
  },
});

export const timesheetPortal = createLegacyPortal({
  id: 'timesheet',
  kind: 'document',
  htmlUrl: '/_legacy/timesheet/index.html',
  pathForId: () => '/timesheet',
});
