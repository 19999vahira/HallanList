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

if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js');
}

createRoot(document.getElementById('root')).render(
  <BrowserRouter>
    <App />
  </BrowserRouter>
);
