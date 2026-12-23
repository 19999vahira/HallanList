import { loadPortalSession } from '../auth/session';

let handlers = {
  getSession: loadPortalSession,
  onAuthRequired() {},
  onIpBlocked() {},
  onGrantRequired() {},
};

let wholesaleGrant = '';
let restaurantAdminGrant = '';

export function configureApi(next) {
  handlers = { ...handlers, ...next };
}

export function setWholesaleGrant(grant) {
  wholesaleGrant = grant || '';
}

export function setRestaurantAdminGrant(grant) {
  restaurantAdminGrant = grant || '';
}

export function apiBase() {
  const host = location.hostname;
  const origin = host === 'localhost' || host === '127.0.0.1'
    ? 'http://localhost:3000'
    : 'https://hallan-picking-backend-6y6a.onrender.com';
  return origin + '/api/';
}

function authHeaders() {
  const session = handlers.getSession();
  const headers = {};
  if (session && session.token) headers.Authorization = 'Bearer ' + session.token;
  if (wholesaleGrant) headers['X-Wholesale-Grant'] = wholesaleGrant;
  if (restaurantAdminGrant) headers['X-Restaurant-Admin-Grant'] = restaurantAdminGrant;
  return headers;
}

async function errorText(res, verb, path, body) {
  const detail = body && body.error ? body.error : '';
  return verb + ' ' + path + ' failed: ' + res.status + (detail ? ' — ' + detail : '');
}

async function throwIfNeeded(res, verb, path) {
  let body = null;
  try {
    body = await res.clone().json();
  } catch (err) {
    body = null;
  }
  if (res.status === 401 && body && body.portalAuthRequired) {
    handlers.onAuthRequired();
    const error = new Error('Your session expired — please sign in again.');
    error.status = res.status;
    error.body = body;
    error.silent = true;
    throw error;
  }
  if (res.status === 403 && body && body.grantRequired) {
    wholesaleGrant = '';
    restaurantAdminGrant = '';
    handlers.onGrantRequired(body.error || 'Enter the password again.');
    const error = new Error(body.error || 'Enter the password again.');
    error.status = res.status;
    error.body = body;
    error.silent = true;
    throw error;
  }
  if (res.status === 403 && body && body.ipNotAllowed) {
    const session = handlers.getSession();
    handlers.onIpBlocked(body.yourIp, !!(session && session.role === 'admin'));
    const error = new Error(body.error || 'Network not allowed');
    error.status = res.status;
    error.body = body;
    error.silent = true;
    throw error;
  }
  const error = new Error(await errorText(res, verb, path, body));
  error.status = res.status;
  error.body = body;
  throw error;
}

export async function apiGet(path) {
  const res = await fetch(apiBase() + path, { headers: authHeaders() });
  if (!res.ok) await throwIfNeeded(res, 'GET', path);
  return res.json();
}

export async function apiPost(path, body) {
  const res = await fetch(apiBase() + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify(body),
  });
  if (!res.ok) await throwIfNeeded(res, 'POST', path);
  return res.json().catch(() => ({}));
}

export async function apiPut(path, body) {
  const res = await fetch(apiBase() + path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify(body),
  });
  if (!res.ok) await throwIfNeeded(res, 'PUT', path);
  return res.json().catch(() => ({}));
}

export async function apiPatch(path, body) {
  const res = await fetch(apiBase() + path, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify(body),
  });
  if (!res.ok) await throwIfNeeded(res, 'PATCH', path);
  return res.json().catch(() => ({}));
}

export async function apiDelete(path) {
  const res = await fetch(apiBase() + path, { method: 'DELETE', headers: authHeaders() });
  if (!res.ok) await throwIfNeeded(res, 'DELETE', path);
  return res.json().catch(() => ({}));
}
