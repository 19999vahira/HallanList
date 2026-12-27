const EXACT = {
  'view-login': '/login',
  'view-login-otp': '/login/verify',
  'view-login-remember': '/login/device',
  'view-ip-blocked': '/ip-blocked',
  'view-ip-setup': '/ip-setup',
  'view-home': '/picking',
  'view-manage-users': '/picking/admin/users',
  'view-manage-ips': '/picking/admin/ips',
  'view-wholesale': '/picking/wholesale',
  'view-promotions': '/picking/data-analysis',
  'view-retail-home': '/picking/lists/retail',
  'view-retail-block-index': '/picking/lists/retail/block',
  'view-retail-block-detail': '/picking/lists/retail/block/detail',
  'view-making-index': '/picking/lists/retail/making',
  'view-making-detail': '/picking/lists/retail/making/detail',
  'view-picking-index': '/picking/lists/retail/picking',
  'view-picking-detail': '/picking/lists/retail/picking/detail',
  'view-unpicked': '/picking/lists/retail/unpicked',
  'view-history-index': '/picking/lists/retail/history',
  'view-history-detail': '/picking/lists/retail/history/detail',
  'view-warehouse-hub': '/picking/warehouse',
  'view-warehouse-closed-lists': '/picking/warehouse/closed',
  'view-warehouse-closed-detail': '/picking/warehouse/closed/list',
  'view-warehouse': '/picking/lists/warehouse',
  'view-category': '/picking/lists/warehouse/category',
  'view-final': '/picking/final',
  'view-whatsapp': '/picking/whatsapp',
  'view-labels': '/picking/labels',
  'view-suppliers-home': '/picking/suppliers',
  'view-credit-notes-home': '/picking/suppliers/credit-notes',
  'view-invoices-hub': '/picking/invoices',
  'view-returns-hub': '/picking/returns',
  'view-location': '/picking/locations',
  'view-stock-info': '/picking/stock',
  'view-stock-data': '/picking/stock/data',
  'view-stock-info-date': '/picking/stock/date',
  'view-front-sheet': '/picking/front-sheet',
};

const PREFIXES = [
  ['warehouse-goods-in', '/picking/warehouse/goods-in'],
  ['warehouse-damage', '/picking/warehouse/damage'],
  ['goods-in', '/picking/goods-in'],
  ['front-sheet', '/picking/front-sheet'],
  ['scan-goods', '/picking/invoices/scan'],
  ['credit-notes', '/picking/suppliers/credit-notes'],
  ['credit-note', '/picking/suppliers/credit-notes'],
  ['location', '/picking/locations'],
  ['shopify', '/picking/stock/shopify'],
  ['online', '/picking/stock/online'],
  ['restaurant', '/picking/restaurant'],
  ['replen', '/picking/replenishment'],
  ['supplier', '/picking/suppliers'],
  ['invoices', '/picking/invoices'],
  ['returns', '/picking/returns'],
  ['making', '/picking/lists/retail/making'],
  ['picking', '/picking/lists/retail/picking'],
  ['history', '/picking/lists/retail/history'],
  ['label', '/picking/labels'],
];

export const PICKING_AUTH_PATHS = new Set([
  '/login',
  '/login/verify',
  '/login/device',
  '/ip-blocked',
  '/ip-setup',
]);

export function pathForView(id) {
  if (EXACT[id]) return EXACT[id];
  const name = id.replace(/^view-/, '');
  for (const [prefix, base] of PREFIXES) {
    if (name === prefix) return base;
    if (name.startsWith(prefix + '-')) return base + '/' + name.slice(prefix.length + 1);
  }
  return '/picking/' + name;
}

export function componentName(viewId) {
  const pascal = viewId
    .replace(/^view-/, '')
    .split('-')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
  return 'Picking' + pascal + 'Page';
}
