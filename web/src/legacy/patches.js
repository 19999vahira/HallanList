const SHOW_VIEW = `function showView(id){
  if(activeTimer.phase === 'making' && id !== 'view-making-detail') stopActiveTimer();
  if(activeTimer.phase === 'picking' && id !== 'view-picking-detail') stopActiveTimer();
  // Leaving the Scan Returns page — stop the ambient scan capture below so
  // a scanner used elsewhere in the app can't get hoovered up by it.
  if(returnsScanModeActive && id !== 'view-returns-scan') deactivateReturnsScanMode();
  document.querySelectorAll('.view').forEach(v=>v.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  window.scrollTo(0,0);
}`;

const SHOW_VIEW_NEXT = `function showView(id){
  window.__hallanCleanup = function(nextId){
    if(activeTimer.phase === 'making' && nextId !== 'view-making-detail') stopActiveTimer();
    if(activeTimer.phase === 'picking' && nextId !== 'view-picking-detail') stopActiveTimer();
    if(returnsScanModeActive && nextId !== 'view-returns-scan') deactivateReturnsScanMode();
  };
  window.__hallanCleanup(id);
  if(window.__hallanPresent) window.__hallanPresent(id);
  else {
    document.querySelectorAll('.view').forEach(v=>v.classList.remove('active'));
    var el = document.getElementById(id);
    if(el) el.classList.add('active');
    window.scrollTo(0,0);
  }
}`;

const SWITCH_AUTH = `function switchAuthView(id){
  ['view-login','view-login-otp','view-login-remember','view-ip-blocked','view-ip-setup','app'].forEach(v => {
    const el = document.getElementById(v);
    if(!el) return;
    if(v === id){ el.style.display = v === 'app' ? 'block' : 'flex'; el.classList.add('active'); }
    else { el.style.display = 'none'; el.classList.remove('active'); }
  });
}`;

const SWITCH_AUTH_NEXT = `function switchAuthView(id){
  if(window.__hallanPresent){
    window.__hallanPresent(id === 'app' ? 'view-home' : id);
    return;
  }
}`;

const BOOT = `portalSession = loadPortalSession();
if(portalSession && portalSession.token){ showApp(); }
document.getElementById('loginName').addEventListener('keydown', e=>{ if(e.key==='Enter') doLogin(); });
document.getElementById('loginPass').addEventListener('keydown', e=>{ if(e.key==='Enter') doLogin(); });`;

const BOOT_NEXT = `portalSession = loadPortalSession();
var __loginName = document.getElementById('loginName');
var __loginPass = document.getElementById('loginPass');
if(__loginName) __loginName.addEventListener('keydown', e=>{ if(e.key==='Enter') doLogin(); });
if(__loginPass) __loginPass.addEventListener('keydown', e=>{ if(e.key==='Enter') doLogin(); });`;

export function patchPickingScript(text) {
  if (!text.includes('function showView(id){')) return text;
  let next = text;
  if (!next.includes(SHOW_VIEW)) throw new Error('Could not find picking showView');
  next = next.replace(SHOW_VIEW, SHOW_VIEW_NEXT);
  if (!next.includes(SWITCH_AUTH)) throw new Error('Could not find picking switchAuthView');
  next = next.replace(SWITCH_AUTH, SWITCH_AUTH_NEXT);
  if (!next.includes(BOOT)) throw new Error('Could not find picking login boot');
  next = next.replace(BOOT, BOOT_NEXT);
  return next;
}

export function patchStaffScript(text) {
  const current = `function showView(id){
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.getElementById(id).classList.add('active');
}`;
  if (!text.includes('function showView(id){')) return text;
  if (!text.includes(current)) throw new Error('Could not find staff showView');
  return text.replace(current, `function showView(id){
  if(window.__hallanPresent) window.__hallanPresent(id);
  else {
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    var el = document.getElementById(id);
    if(el) el.classList.add('active');
  }
}`);
}

export function patchManagementScript(text) {
  const current = `function showView(id){
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  window.scrollTo(0,0);
}`;
  if (!text.includes('function showView(id){')) return text;
  if (!text.includes(current)) throw new Error('Could not find management showView');
  return text.replace(current, `function showView(id){
  if(window.__hallanPresent) window.__hallanPresent(id);
  else {
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    var el = document.getElementById(id);
    if(el) el.classList.add('active');
    window.scrollTo(0,0);
  }
}`);
}

export function patchRotaScheduleScript(text) {
  const needle = "function activateTab(tabName){\n    document.querySelectorAll('nav a[data-tab]')";
  if (!text.includes('function activateTab(tabName)')) return text;
  if (!text.includes(needle)) throw new Error('Could not find rota activateTab');
  return text.replace(
    needle,
    "function activateTab(tabName){\n    if(window.__hallanRotaTab && !window.__hallanRotaFromRoute) window.__hallanRotaTab(tabName);\n    document.querySelectorAll('nav a[data-tab]')"
  );
}

const PICKING_AUTH = new Set([
  'view-login',
  'view-login-otp',
  'view-login-remember',
  'view-ip-blocked',
  'view-ip-setup',
]);

export function presentPickingChrome(id, host) {
  const app = host.querySelector('#app');
  if (app) app.style.display = PICKING_AUTH.has(id) ? 'none' : 'block';
  if (id === 'view-ip-blocked' || id === 'view-ip-setup') {
    const ip = sessionStorage.getItem('hallan_blocked_ip') || '';
    const blocked = host.querySelector('#ipBlockedYourIp');
    const setup = host.querySelector('#ipSetupYourIp');
    if (id === 'view-ip-blocked' && blocked && ip && !blocked.textContent) {
      blocked.textContent = 'Your network: ' + ip;
    }
    if (id === 'view-ip-setup' && setup && ip && !setup.textContent) setup.textContent = ip;
  }
}
