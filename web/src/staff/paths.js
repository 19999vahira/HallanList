export const STAFF_PATHS = {
  'view-login': '/staff',
  'view-otp': '/staff/verify',
  'view-forgot': '/staff/forgot',
  'view-holiday': '/staff/holiday',
  'view-holiday-form': '/staff/holiday/request',
  'view-hr-admin': '/staff/hr',
};

export const STAFF_PUBLIC_PATHS = new Set(['/staff', '/staff/verify', '/staff/forgot']);

export function staffPathForView(id) {
  return STAFF_PATHS[id] || '/staff';
}

export function staffComponentName(viewId) {
  const pascal = viewId
    .replace(/^view-/, '')
    .split('-')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
  return 'Staff' + pascal + 'Page';
}
