const SESSION_KEY = 'hallan_portal_session';

export function loadPortalSession() {
  try {
    return JSON.parse(localStorage.getItem(SESSION_KEY) || 'null');
  } catch (err) {
    return null;
  }
}

export function savePortalSession(session) {
  localStorage.setItem(SESSION_KEY, JSON.stringify(session));
}

export function clearPortalSession() {
  localStorage.removeItem(SESSION_KEY);
}

export function portalCan(session, moduleKey) {
  if (!session) return false;
  if (session.role === 'admin') return true;
  return (session.modules || []).includes(moduleKey);
}

export function loadPortalDevice() {
  try {
    return JSON.parse(localStorage.getItem('hallan_portal_device') || 'null');
  } catch (err) {
    return null;
  }
}

export function loadSkipEmailDevice() {
  try {
    const device = JSON.parse(localStorage.getItem('hallan_portal_skip_email') || 'null');
    if (!device || !device.deviceId || !device.deviceSecret) return null;
    return device;
  } catch (err) {
    return null;
  }
}
