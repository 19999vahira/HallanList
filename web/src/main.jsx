import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import App from './App';
import { configureApi } from './api/client';
import { clearPortalSession, loadPortalSession } from './auth/session';

configureApi({
  getSession: loadPortalSession,
  onAuthRequired() {
    clearPortalSession();
    const path = window.location.pathname;
    if (path !== '/login' && !path.startsWith('/login/')) window.location.assign('/login');
  },
  onIpBlocked(ip, isAdmin) {
    sessionStorage.setItem('hallan_blocked_ip', ip || '');
    window.location.assign(isAdmin ? '/ip-setup' : '/ip-blocked');
  },
  onGrantRequired() {},
});

function registerPortalWorker() {
  if (!import.meta.env.PROD || !('serviceWorker' in navigator)) return;
  navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' }).then((registration) => {
    registration.update();
  }).catch(() => {});
  let refreshing = false;
  const hadController = Boolean(navigator.serviceWorker.controller);
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!hadController || refreshing) return;
    refreshing = true;
    window.location.reload();
  });
}

function startApp() {
  registerPortalWorker();
  createRoot(document.getElementById('root')).render(
    <BrowserRouter>
      <App />
    </BrowserRouter>
  );
}

if (window.__hallanCacheReady) {
  window.__hallanCacheReady.then(startApp).catch(startApp);
} else {
  startApp();
}
