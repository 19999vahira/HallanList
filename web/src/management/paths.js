export const MANAGEMENT_PATHS = {
  'view-login': '/management',
  'view-zones': '/management/zones',
  'view-locations': '/management/locations',
  'view-users': '/management/users',
};

export function managementPathForView(id) {
  return MANAGEMENT_PATHS[id] || '/management';
}

export function managementComponentName(viewId) {
  const pascal = viewId
    .replace(/^view-/, '')
    .split('-')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
  return 'Management' + pascal + 'Page';
}
