import { useEffect, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import './scanGoods.css';

const TOKEN_KEY = 'hallan_scan_goods_token';
const IDLE_MS = 15 * 60 * 1000;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function apiOrigin() {
  const host = location.hostname;
  const root = host === 'localhost' || host === '127.0.0.1'
    ? 'http://localhost:3000'
    : 'https://hallan-picking-backend-6y6a.onrender.com';
  return root + '/api/scan-portal/';
}

async function scanApi(path, { method = 'GET', body, token } = {}) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(apiOrigin() + path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    throw new Error('Cannot reach the server. Check the connection and try again.');
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    const error = new Error(data.error || 'Sign in again');
    error.auth = true;
    error.idle = !!data.idle;
    throw error;
  }
  if (res.status === 403 && data.ipNotAllowed) {
    const error = new Error(data.error || 'This portal cannot be used from this network. Ask an admin to add it.');
    error.ipNotAllowed = true;
    throw error;
  }
  if (!res.ok) throw new Error(data.error || 'Something went wrong');
  return data;
}

function showDate(iso) {
  const match = String(iso || '').match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!match) return '—';
  return match[3] + '/' + match[2] + '/' + match[1];
}

function showWhen(value) {
  const match = String(value || '').match(/^(\d{4})-(\d{2})-(\d{2})(?:\s+(\d{2}:\d{2}))?/);
  if (!match) return value || '';
  return match[3] + '/' + match[2] + '/' + match[1] + (match[4] ? ' ' + match[4] : '');
}

function daysInMonth(year, month) {
  return new Date(year, month, 0).getDate();
}

function isDamage(item) {
  return String(item.line_kind || 'GOOD').toUpperCase() === 'DAMAGE';
}

function expiresSoon(iso) {
  const match = String(iso || '').match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!match) return false;
  const expiry = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  const limit = new Date();
  limit.setHours(0, 0, 0, 0);
  limit.setMonth(limit.getMonth() + 6);
  return expiry.getTime() < limit.getTime();
}

function csvCell(value) {
  const text = value === null || value === undefined ? '' : String(value);
  return /[",\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

export default function ScanGoodsApp() {
  const navigate = useNavigate();
  const { sessionId } = useParams();
  const barcodeRef = useRef(null);
  const signOutRef = useRef(() => {});
  const scanTimer = useRef(null);
  const scanLock = useRef(false);
  const pendingScan = useRef('');
  const lookupRef = useRef(async () => {});
  const [ready, setReady] = useState(false);
  const [token, setToken] = useState('');
  const [user, setUser] = useState(null);
  const [notice, setNotice] = useState('');
  const [screen, setScreen] = useState('login');
  const [busy, setBusy] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loginError, setLoginError] = useState('');
  const [sessions, setSessions] = useState([]);
  const [openCount, setOpenCount] = useState(null);
  const [readyOrders, setReadyOrders] = useState([]);
  const [supplierQuery, setSupplierQuery] = useState('');
  const [suppliers, setSuppliers] = useState([]);
  const [chosenSupplier, setChosenSupplier] = useState(null);
  const [session, setSession] = useState(null);
  const [items, setItems] = useState([]);
  const [damageMode, setDamageMode] = useState(false);
  const [lookupError, setLookupError] = useState('');
  const [choices, setChoices] = useState(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchHits, setSearchHits] = useState([]);
  const [entry, setEntry] = useState(null);
  const [dup, setDup] = useState(null);
  const [confirmFinish, setConfirmFinish] = useState(false);
  const [shortOpen, setShortOpen] = useState(false);
  const [clock, setClock] = useState('');
  const [landOn, setLandOn] = useState(null);

  signOutRef.current = (message) => {
    sessionStorage.removeItem(TOKEN_KEY);
    setToken('');
    setUser(null);
    setSession(null);
    setItems([]);
    setEntry(null);
    setChoices(null);
    setSearchOpen(false);
    setDup(null);
    setConfirmFinish(false);
    setShortOpen(false);
    setScreen('login');
    setNotice(message || '');
    setLoginError('');
    if (sessionId) navigate('/scangoods', { replace: true });
  };

  async function call(path, options) {
    try {
      return await scanApi(path, { ...options, token });
    } catch (err) {
      if (err.auth) {
        signOutRef.current(err.idle ? err.message : 'Sign in again');
        throw err;
      }
      throw err;
    }
  }

  useEffect(() => {
    document.title = 'Scan Goods';
    const saved = sessionStorage.getItem(TOKEN_KEY) || '';
    if (!saved) {
      setReady(true);
      return;
    }
    scanApi('me', { token: saved })
      .then((data) => {
        setToken(saved);
        setUser(data.user);
        setReady(true);
      })
      .catch((err) => {
        sessionStorage.removeItem(TOKEN_KEY);
        setNotice(err.idle || err.ipNotAllowed ? err.message : '');
        setReady(true);
      });
  }, []);

  useEffect(() => {
    if (!token) return undefined;
    let timer = setTimeout(() => signOutRef.current('Signed out after 15 minutes of inactivity'), IDLE_MS);
    const bump = () => {
      clearTimeout(timer);
      timer = setTimeout(() => signOutRef.current('Signed out after 15 minutes of inactivity'), IDLE_MS);
    };
    const events = ['pointerdown', 'keydown', 'touchstart'];
    events.forEach((name) => window.addEventListener(name, bump, { passive: true }));
    return () => {
      clearTimeout(timer);
      events.forEach((name) => window.removeEventListener(name, bump));
    };
  }, [token]);

  useEffect(() => {
    if (!token) {
      setScreen('login');
      return;
    }
    if (sessionId) setScreen('till');
    else setScreen((current) => (current === 'login' ? 'hub' : current));
  }, [token, sessionId]);

  useEffect(() => {
    const tick = () => {
      setClock(new Date().toLocaleString('en-GB', {
        weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
      }));
    };
    tick();
    const id = setInterval(tick, 30000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    if (!token || screen !== 'hub') return;
    call('sessions').then((data) => {
      setOpenCount((data.sessions || []).length);
    }).catch(() => setOpenCount(null));
    call('ready-orders').then((data) => {
      setReadyOrders(data.orders || []);
    }).catch(() => setReadyOrders([]));
  }, [token, screen]);

  useEffect(() => {
    if (!token || !sessionId || screen !== 'till') return;
    let cancelled = false;
    setLookupError('');
    call('sessions/' + sessionId).then((data) => {
      if (cancelled) return;
      setSession(data.session);
      setItems(data.items || []);
    }).catch((err) => {
      if (!cancelled && !err.auth) setLookupError(err.message);
    });
    return () => { cancelled = true; };
  }, [token, sessionId, screen]);

  useEffect(() => {
    if (screen !== 'till' || entry || choices || searchOpen || confirmFinish || shortOpen) return undefined;
    const timer = setTimeout(() => barcodeRef.current && barcodeRef.current.focus(), 60);
    return () => clearTimeout(timer);
  }, [screen, entry, choices, searchOpen, confirmFinish, shortOpen, damageMode]);

  useEffect(() => {
    if (!searchOpen) return undefined;
    const q = searchQuery.trim();
    if (q.length < 2) {
      setSearchHits([]);
      return undefined;
    }
    const timer = setTimeout(() => {
      const suppid = session && session.suppid ? '&suppid=' + encodeURIComponent(session.suppid) : '';
      call('search?q=' + encodeURIComponent(q) + suppid)
        .then((data) => setSearchHits(data.items || []))
        .catch(() => setSearchHits([]));
    }, 250);
    return () => clearTimeout(timer);
  }, [searchOpen, searchQuery, session]);

  useEffect(() => {
    if (screen !== 'create') return undefined;
    const q = supplierQuery.trim();
    if (q.length < 2) {
      setSuppliers([]);
      return undefined;
    }
    const timer = setTimeout(() => {
      call('suppliers?q=' + encodeURIComponent(q))
        .then((data) => setSuppliers(data.items || []))
        .catch(() => setSuppliers([]));
    }, 250);
    return () => clearTimeout(timer);
  }, [screen, supplierQuery]);

  async function signIn(event) {
    event.preventDefault();
    setLoginError('');
    setBusy(true);
    try {
      const data = await scanApi('login', { method: 'POST', body: { username, password } });
      sessionStorage.setItem(TOKEN_KEY, data.token);
      setToken(data.token);
      setUser(data.user);
      setPassword('');
      setNotice('');
      setScreen('hub');
    } catch (err) {
      setLoginError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function goHub() {
    setScreen('hub');
    setLookupError('');
    if (sessionId) navigate('/scangoods');
  }

  async function openContinue() {
    setScreen('continue');
    setSessions(null);
    try {
      const data = await call('sessions');
      const rows = data.sessions || [];
      setSessions(rows);
      setOpenCount(rows.length);
    } catch (err) {
      setSessions([]);
      if (!err.auth) setLoginError(err.message);
    }
  }

  async function startSession() {
    if (!chosenSupplier) return;
    setBusy(true);
    try {
      const created = await call('sessions', {
        method: 'POST',
        body: { suppid: chosenSupplier.suppid, supplier_name: chosenSupplier.name },
      });
      setChosenSupplier(null);
      setSupplierQuery('');
      setDamageMode(false);
      navigate('/scangoods/session/' + created.session_id);
    } catch (err) {
      if (!err.auth) setLoginError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function openReadyOrder(orderId) {
    setBusy(true);
    setLoginError('');
    try {
      const opened = await call('ready-orders/' + orderId + '/open', { method: 'POST', body: {} });
      setDamageMode(false);
      navigate('/scangoods/session/' + opened.session_id);
    } catch (err) {
      if (!err.auth) setLoginError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function reloadSession() {
    const data = await call('sessions/' + sessionId);
    setSession(data.session);
    setItems(data.items || []);
  }

  function openEntry(product, kind, existing) {
    const parts = existing && existing.expiry_date ? String(existing.expiry_date).slice(0, 10).split('-') : [];
    const year = parts[0] ? Number(parts[0]) : null;
    const month = parts[1] ? Number(parts[1]) : null;
    const day = parts[2] ? Number(parts[2]) : null;
    const editing = !!existing;
    setEntry({
      product: product || {
        stockid: existing.stockid,
        name: existing.item_name,
        barcode: existing.barcode,
        pack_size: existing.pack_size,
        current_stock: existing.current_stock,
        catno: existing.catno,
      },
      kind: existing ? (isDamage(existing) ? 'DAMAGE' : 'GOOD') : kind,
      itemId: existing ? existing.item_id : null,
      year,
      month,
      day,
      step: editing || (year && month && day) ? 'qty' : 'year',
      quantity: existing ? String(existing.quantity) : '',
      error: '',
    });
    setChoices(null);
    setSearchOpen(false);
    setDup(null);
  }

  async function lookupCode(code) {
    const trimmed = String(code || '').trim();
    if (!trimmed || !session || lockedSession()) return;
    if (scanLock.current) {
      pendingScan.current = trimmed;
      return;
    }
    clearTimeout(scanTimer.current);
    scanLock.current = true;
    setLookupError('');
    setBusy(true);
    try {
      const suppid = session.suppid ? '?suppid=' + encodeURIComponent(session.suppid) : '';
      const data = await call('lookup/' + encodeURIComponent(trimmed) + suppid);
      if (barcodeRef.current && barcodeRef.current.value.trim() === trimmed) barcodeRef.current.value = '';
      if (data.items && data.items.length > 1) {
        setChoices(data.items);
        return;
      }
      if (!data.item) {
        setLookupError('No product for barcode ' + trimmed);
        return;
      }
      openEntry(data.item, damageMode ? 'DAMAGE' : 'GOOD', null);
    } catch (err) {
      if (!err.auth) setLookupError(err.message);
    } finally {
      scanLock.current = false;
      setBusy(false);
      const next = pendingScan.current;
      pendingScan.current = '';
      if (next && next !== trimmed) lookupRef.current(next);
    }
  }

  function lockedSession() {
    return !!(entry || choices || searchOpen || confirmFinish || shortOpen || (session && String(session.status || '').toUpperCase() === 'COMPLETED'));
  }

  function queueScan(value) {
    clearTimeout(scanTimer.current);
    const trimmed = String(value || '').trim();
    if (trimmed.length < 4 || lockedSession()) return;
    scanTimer.current = setTimeout(() => lookupRef.current(trimmed), 180);
  }

  lookupRef.current = lookupCode;

  useEffect(() => {
    if (!landOn) return undefined;
    const row = document.querySelector('.sg-line[data-item-id="' + CSS.escape(String(landOn)) + '"]');
    const sheet = row && row.closest('.sg-sheet');
    if (!row || !sheet) return undefined;
    const head = sheet.querySelector('.sg-line-head');
    const headHeight = head ? head.getBoundingClientRect().height : 0;
    const delta = row.getBoundingClientRect().top - sheet.getBoundingClientRect().top - headHeight;
    sheet.scrollTop += delta;
    row.classList.add('sg-land');
    const timer = setTimeout(() => row.classList.remove('sg-land'), 1600);
    return () => clearTimeout(timer);
  }, [landOn, items]);

  async function saveEntry(force) {
    if (!entry) return;
    const kind = entry.kind;
    const expiry = entry.year && entry.month && entry.day
      ? entry.year + '-' + String(entry.month).padStart(2, '0') + '-' + String(entry.day).padStart(2, '0')
      : null;
    const quantity = parseInt(entry.quantity, 10);
    if (!quantity || quantity < 1) {
      setEntry({ ...entry, error: 'Enter a quantity' });
      return;
    }
    if (kind !== 'DAMAGE' && !expiry) {
      setEntry({ ...entry, error: 'Pick the expiry date' });
      return;
    }
    if (!entry.itemId && !force) {
      const total = items
        .filter((item) => String(item.stockid) === String(entry.product.stockid) && (isDamage(item) ? 'DAMAGE' : 'GOOD') === kind)
        .reduce((sum, item) => sum + (Number(item.quantity) || 0), 0);
      if (total > 0) {
        setDup({ total, quantity });
        return;
      }
    }
    setBusy(true);
    try {
      let savedId = entry.itemId ? Number(entry.itemId) : null;
      if (entry.itemId) {
        await call('items/' + entry.itemId, { method: 'PUT', body: { expiry_date: expiry, quantity } });
      } else {
        const created = await call('sessions/' + session.session_id + '/items', {
          method: 'POST',
          body: {
            stockid: entry.product.stockid,
            item_name: entry.product.name,
            barcode: entry.product.barcode,
            pack_size: entry.product.pack_size,
            expiry_date: expiry,
            quantity,
            line_kind: kind,
          },
        });
        savedId = created && created.item_id ? Number(created.item_id) : null;
      }
      await reloadSession();
      setEntry(null);
      setDup(null);
      if (savedId) setLandOn(savedId);
    } catch (err) {
      if (!err.auth) setEntry((current) => current && { ...current, error: err.message });
    } finally {
      setBusy(false);
    }
  }

  async function removeEntry() {
    if (!entry || !entry.itemId) return;
    setBusy(true);
    try {
      await call('items/' + entry.itemId, { method: 'DELETE' });
      await reloadSession();
      setEntry(null);
    } catch (err) {
      if (!err.auth) setEntry((current) => current && { ...current, error: err.message });
    } finally {
      setBusy(false);
    }
  }

  function downloadShortDates() {
    const rows = items.filter((item) => expiresSoon(item.expiry_date));
    if (!rows.length || !session) return;
    const person = session.scanned_by + (session.scan_username ? ' (' + session.scan_username + ')' : '');
    const lines = [['Name', 'Barcode', 'Expiry', 'Quantity', 'Person'].map(csvCell).join(',')];
    rows.forEach((item) => {
      lines.push([item.item_name, item.barcode || '', showDate(item.expiry_date), item.quantity, person].map(csvCell).join(','));
    });
    const blob = new Blob(['\uFEFF' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'short-dates.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function finishSession() {
    setBusy(true);
    try {
      await call('sessions/' + session.session_id + '/complete', { method: 'POST', body: {} });
      setConfirmFinish(false);
      goHub();
    } catch (err) {
      if (!err.auth) setLookupError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (!ready) return <div className="sg-app" />;

  const goods = items.filter((item) => !isDamage(item));
  const damages = items.filter((item) => isDamage(item));
  const locked = session && String(session.status || '').toUpperCase() === 'COMPLETED';

  return (
    <div className="sg-app">
      {screen === 'login' && (
        <div className="sg-login">
          <div className="sg-mark"><span>HALLAN</span> GOODS IN</div>
          <form className="sg-card" onSubmit={signIn}>
            <h1>Scan Goods</h1>
            <p>Sign in with the user id from the office.</p>
            {notice && <div className="sg-error">{notice}</div>}
            {loginError && <div className="sg-error">{loginError}</div>}
            <label className="sg-field">User id
              <input value={username} autoComplete="username" onChange={(event) => setUsername(event.target.value)} />
            </label>
            <label className="sg-field">Password
              <input type="password" value={password} autoComplete="current-password" onChange={(event) => setPassword(event.target.value)} />
            </label>
            <button className="sg-btn sg-btn-red sg-wide" disabled={busy || !username.trim() || !password}>Sign in</button>
          </form>
        </div>
      )}

      {screen === 'hub' && user && (
        <div className="sg-hub">
          <div className="sg-topbar">
            <div className="sg-mark"><span>HALLAN</span> GOODS IN</div>
            <button className="sg-btn sg-btn-ghost" type="button" onClick={() => signOutRef.current('')}>Sign out</button>
          </div>
          <div className="sg-who">{user.name} · {user.username} · {clock}</div>
          <div className="sg-tiles">
            <button className="sg-tile sg-tile-new" type="button" onClick={() => { setScreen('create'); setLoginError(''); setChosenSupplier(null); setSupplierQuery(''); }}>
              <strong>Create new goods in</strong>
              <span>Start a fresh scan for a delivery</span>
            </button>
            <button className="sg-tile sg-tile-open" type="button" onClick={openContinue}>
              <strong>Continue scan goods</strong>
              <span>{openCount == null ? 'Open a scan already in progress' : (openCount === 0 ? 'Nothing in progress' : openCount + ' scan' + (openCount === 1 ? '' : 's') + ' in progress')}</span>
            </button>
          </div>
          {loginError && <div className="sg-error">{loginError}</div>}
          {readyOrders.length > 0 && (
            <div className="sg-ready">
              <h2>Ready to scan</h2>
              <div className="sg-list">
                {readyOrders.map((row) => (
                  <button className="sg-pick" type="button" key={row.order_id} disabled={busy} onClick={() => openReadyOrder(row.order_id)}>
                    <span>
                      <b>{row.supplier_name}</b>
                      <small>Yes on {showDate(row.scanning_yes_at)}</small>
                    </span>
                    <span className="sg-qty">Scan</span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {screen === 'create' && user && (
        <div className="sg-create">
          <div className="sg-topbar">
            <button className="sg-btn sg-btn-ghost" type="button" onClick={goHub}>Back</button>
            <div className="sg-who">Scanning as {user.name}</div>
          </div>
          <div className="sg-card" style={{ width: 'min(720px, 100%)' }}>
            <h1>New goods in</h1>
            <p>Search the supplier, then start. Your name is saved on the scan.</p>
            {loginError && <div className="sg-error">{loginError}</div>}
            <label className="sg-field">Supplier
              <input value={supplierQuery} placeholder="Type the supplier name" onChange={(event) => { setSupplierQuery(event.target.value); setChosenSupplier(null); }} />
            </label>
            {chosenSupplier && <div className="sg-error" style={{ background: '#dcfce7', color: '#14532d' }}>Supplier: {chosenSupplier.name}</div>}
            <div className="sg-results">
              {suppliers.map((supplier) => (
                <button type="button" key={supplier.suppid} onClick={() => { setChosenSupplier(supplier); setSuppliers([]); setSupplierQuery(supplier.name); }}>
                  <b>{supplier.name}</b>
                </button>
              ))}
            </div>
            <button className="sg-btn sg-btn-red sg-wide" type="button" disabled={!chosenSupplier || busy} onClick={startSession}>Start scanning</button>
          </div>
        </div>
      )}

      {screen === 'continue' && (
        <div className="sg-continue">
          <div className="sg-topbar">
            <button className="sg-btn sg-btn-ghost" type="button" onClick={goHub}>Back</button>
            <div className="sg-who">{user && user.name}</div>
          </div>
          <div className="sg-list">
            {sessions == null && <div className="sg-card"><h1>Loading…</h1></div>}
            {sessions && sessions.length === 0 && <div className="sg-card"><h1>Nothing in progress</h1><p>Start a new goods in from the previous screen.</p></div>}
            {sessions && sessions.map((row) => (
              <button className="sg-pick" type="button" key={row.session_id} onClick={() => navigate('/scangoods/session/' + row.session_id)}>
                <span>
                  <b>{row.supplier_name}</b>
                  <small>{row.scanned_by}{row.scan_username ? ' · ' + row.scan_username : ''} · {showWhen(row.started_at)}</small>
                </span>
                <span className="sg-qty">{row.item_count}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {screen === 'till' && (
        <div className={'sg-till' + (damageMode ? ' damage' : '')}>
          <header className="sg-head">
            <button className="sg-btn sg-btn-ghost sg-back" type="button" onClick={goHub}>Back</button>
            <div className="sg-title">
              <div className="sg-kicker">{damageMode ? 'Damages' : 'Goods in'}</div>
              <h1>{session ? session.supplier_name : 'Loading…'}</h1>
              <p className="sg-who-line">
                <strong>{user ? user.name : ''}</strong>
                <span>{user ? user.username : ''}</span>
                <span>{clock || (session ? showWhen(session.started_at) : '')}</span>
              </p>
            </div>
            <div className="sg-counts">
              <b>{goods.length} good</b>
              <b className="damage">{damages.length} damaged</b>
            </div>
          </header>
          <div className={'sg-sheet' + (damageMode ? ' damage' : '')}>
            {locked && <div className="sg-banner">This scan is finished. Open it from Finished Scans in the office if it needs changing.</div>}
            {lookupError && <div className="sg-banner">{lookupError}</div>}
            <div className="sg-line-head"><span>Name</span><span>Barcode</span><span>Expiry</span><span>Qty</span></div>
            {!damageMode && goods.length === 0 && <div className="sg-empty">No items yet. Scan a barcode to start.</div>}
            {!damageMode && goods.map((item) => (
              <button className="sg-line" type="button" key={item.item_id} data-item-id={item.item_id} onClick={() => openEntry(null, 'GOOD', item)}>
                <b>{expiresSoon(item.expiry_date) ? <i className="sg-dot" /> : <i className="sg-dot off" />}<span>{item.item_name}</span></b>
                <span className="barcode">{item.barcode || '—'}</span>
                <span className="expiry">{showDate(item.expiry_date)}</span>
                <span className="qty">{item.quantity}</span>
              </button>
            ))}
            {damageMode && damages.length === 0 && <div className="sg-empty">Scan a damaged barcode, or search the name. It opens as soon as the code is read.</div>}
            {damageMode && damages.map((item) => (
              <button className="sg-line" type="button" key={item.item_id} data-item-id={item.item_id} onClick={() => openEntry(null, 'DAMAGE', item)}>
                <b>{expiresSoon(item.expiry_date) ? <i className="sg-dot" /> : <i className="sg-dot off" />}<span>{item.item_name}</span></b>
                <span className="barcode">{item.barcode || '—'}</span>
                <span className="expiry">{showDate(item.expiry_date)}</span>
                <span className="qty">{item.quantity}</span>
              </button>
            ))}
          </div>
          <form className={'sg-scanbar' + (damageMode ? ' damage' : '')} onSubmit={(event) => { event.preventDefault(); clearTimeout(scanTimer.current); lookupRef.current(barcodeRef.current ? barcodeRef.current.value : ''); }}>
            <label>{damageMode ? 'Damaged product' : 'Goods in'}
              <input
                ref={barcodeRef}
                disabled={locked}
                autoComplete="off"
                placeholder={damageMode ? 'Scan a damaged barcode' : 'Scan a barcode'}
                onChange={(event) => queueScan(event.target.value)}
              />
            </label>
          </form>
          <aside className="sg-rail">
            <button className="sg-btn sg-btn-blue" type="button" disabled={locked} onClick={() => { setDamageMode(false); barcodeRef.current && barcodeRef.current.focus(); }}>Scan</button>
            <button className="sg-btn sg-btn-teal" type="button" disabled={locked} onClick={() => { const field = barcodeRef.current; if (field) { field.focus(); field.select(); } }}>Barcode</button>
            <button className="sg-btn sg-btn-green" type="button" disabled={locked} onClick={() => { setSearchQuery(''); setSearchHits([]); setSearchOpen(true); }}>Search</button>
            <button className={'sg-btn sg-btn-red' + (damageMode ? ' on' : '')} type="button" disabled={locked} onClick={() => { setDamageMode((on) => !on); setLookupError(''); }}>Damages</button>
            <button className="sg-btn sg-btn-crimson" type="button" onClick={() => setShortOpen(true)}>Short dates</button>
            <button className="sg-btn sg-btn-orange" type="button" disabled={locked || items.length === 0} onClick={() => setConfirmFinish(true)}>Finish</button>
          </aside>
        </div>
      )}

      {choices && (
        <div className="sg-overlay">
          <div className="sg-overlay-card">
            <h2>Which product?</h2>
            <p className="meta">That barcode matches more than one item.</p>
            <div className="sg-results">
              {choices.map((item) => (
                <button type="button" key={item.stockid + '-' + item.barcode} onClick={() => openEntry(item, damageMode ? 'DAMAGE' : 'GOOD', null)}>
                  <b>{item.name}</b>
                  <small>{item.barcode}</small>
                </button>
              ))}
            </div>
            <div className="sg-actions" style={{ marginTop: 12 }}>
              <button className="sg-btn sg-btn-navy" type="button" onClick={() => setChoices(null)}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {searchOpen && (
        <div className="sg-overlay">
          <div className={'sg-overlay-card' + (damageMode ? ' damage' : '')}>
            <h2>{damageMode ? 'Search a damaged product' : 'Search by name'}</h2>
            <label className="sg-field">Name
              <input autoFocus value={searchQuery} placeholder="Type part of the name" onChange={(event) => setSearchQuery(event.target.value)} />
            </label>
            <div className="sg-results">
              {searchHits.map((item) => (
                <button type="button" key={item.stockid} onClick={() => openEntry(item, damageMode ? 'DAMAGE' : 'GOOD', null)}>
                  <b>{item.name}</b>
                  <small>{item.barcode || 'No barcode'}</small>
                </button>
              ))}
              {searchQuery.trim().length >= 2 && searchHits.length === 0 && <p className="meta">No products match that name.</p>}
            </div>
            <div className="sg-actions">
              <button className="sg-btn sg-btn-navy" type="button" onClick={() => setSearchOpen(false)}>Close</button>
            </div>
          </div>
        </div>
      )}

      {entry && (
        <EntrySheet
          entry={entry}
          busy={busy}
          onChange={setEntry}
          onSave={() => saveEntry(false)}
          onRemove={removeEntry}
          onClose={() => { setEntry(null); setDup(null); }}
        />
      )}

      {dup && entry && (
        <div className="sg-overlay">
          <div className="sg-overlay-card">
            <h2>Already on this list</h2>
            <p className="meta">Qty {dup.total} is already here. Add {dup.quantity} more?</p>
            <div className="sg-actions">
              <button className="sg-btn sg-btn-navy" type="button" onClick={() => setDup(null)}>No</button>
              <button className="sg-btn sg-btn-red" type="button" disabled={busy} onClick={() => saveEntry(true)}>Add more</button>
            </div>
          </div>
        </div>
      )}

      {shortOpen && (
        <div className="sg-overlay">
          <div className="sg-overlay-card short">
            <h2>Expires within 6 months</h2>
            <p className="meta">A red dot marks these on the goods list. Download keeps this list only.</p>
            <div className="sg-results">
              {items.filter((item) => expiresSoon(item.expiry_date)).map((item) => (
                <div className="sg-short" key={item.item_id}>
                  <i className="sg-dot" />
                  <span>
                    <b>{item.item_name}</b>
                    <small>{item.barcode || 'No barcode'} · {showDate(item.expiry_date)} · Qty {item.quantity}</small>
                  </span>
                </div>
              ))}
              {items.filter((item) => expiresSoon(item.expiry_date)).length === 0 && <p className="meta">Nothing on this scan expires within 6 months.</p>}
            </div>
            <div className="sg-actions">
              <button className="sg-btn sg-btn-navy" type="button" onClick={() => setShortOpen(false)}>Close</button>
              <button className="sg-btn sg-btn-crimson" type="button" disabled={!items.some((item) => expiresSoon(item.expiry_date))} onClick={downloadShortDates}>Download</button>
            </div>
          </div>
        </div>
      )}

      {confirmFinish && (
        <div className="sg-overlay">
          <div className="sg-overlay-card">
            <h2>Finish this goods in?</h2>
            <p className="meta">It leaves this screen and shows under Finished Scans in the office, with your name on it.</p>
            <div className="sg-actions">
              <button className="sg-btn sg-btn-navy" type="button" onClick={() => setConfirmFinish(false)}>Keep scanning</button>
              <button className="sg-btn sg-btn-orange" type="button" disabled={busy} onClick={finishSession}>Finish</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function EntrySheet({ entry, busy, onChange, onSave, onRemove, onClose }) {
  const damage = entry.kind === 'DAMAGE';
  const start = new Date().getFullYear();
  const years = [];
  for (let year = start; year <= start + 5; year += 1) years.push(year);
  if (entry.year && !years.includes(entry.year)) years.unshift(entry.year);
  const dayCount = entry.year && entry.month ? daysInMonth(entry.year, entry.month) : 31;
  const expiryLine = entry.year && entry.month
    ? MONTHS[entry.month - 1] + ' ' + entry.year + ' — pick the day'
    : (entry.year ? entry.year + ' — pick the month' : 'Pick the year, then the month, then the day');

  function pressQty(key) {
    onChange((current) => {
      let quantity = String(current.quantity || '');
      if (key === 'C') quantity = '';
      else if (key === 'B') quantity = quantity.slice(0, -1);
      else if (quantity.length < 6) quantity = (quantity === '0' ? '' : quantity) + key;
      return { ...current, quantity, error: '' };
    });
  }

  function changeQty(delta) {
    const current = parseInt(entry.quantity, 10);
    if (!current) {
      onChange({ ...entry, quantity: delta > 0 ? '1' : '' });
      return;
    }
    const next = current + delta;
    onChange({ ...entry, quantity: next < 1 ? '' : String(next) });
  }

  return (
    <div className="sg-overlay">
      <div className={'sg-overlay-card' + (damage ? ' damage' : '')}>
        <h2>{entry.product.name}</h2>
        <p className="meta">
          {entry.product.barcode || 'No barcode'}
          {damage ? ' · Damaged quantity' : ' · Goods in'}
        </p>
        <p className="sg-stock">Current stock: {entry.product.current_stock === null || entry.product.current_stock === undefined || entry.product.current_stock === '' ? '—' : entry.product.current_stock} · Cat no: {entry.product.catno === null || entry.product.catno === undefined || entry.product.catno === '' ? '—' : entry.product.catno}</p>
        {entry.error && <div className="sg-error">{entry.error}</div>}
        {entry.step !== 'qty' && (
          <>
            <div className="sg-step">
              <span>Expiry</span>
              {damage && <button className="sg-btn sg-btn-navy" type="button" onClick={() => onChange({ ...entry, year: null, month: null, day: null, step: 'qty', error: '' })}>No date</button>}
            </div>
            <p className="sg-date-now">{expiryLine}</p>
            <div className="sg-date-block">
              <div className="sg-date-label">Year</div>
              <div className="sg-chips">
                {years.map((year) => (
                  <button type="button" key={year} className={entry.year === year ? 'sg-on' : ''} onClick={() => onChange({ ...entry, year, month: null, day: null, step: 'year', error: '' })}>{year}</button>
                ))}
              </div>
            </div>
            <div className="sg-date-block">
              <div className="sg-date-label">Month</div>
              <div className="sg-chips months">
                {MONTHS.map((name, index) => (
                  <button type="button" key={name} className={entry.month === index + 1 ? 'sg-on' : ''} disabled={!entry.year} onClick={() => onChange({ ...entry, month: index + 1, day: null, step: 'year', error: '' })}>{name}</button>
                ))}
              </div>
            </div>
            <div className="sg-date-block">
              <div className="sg-date-label">Day</div>
              {entry.year && entry.month ? (
                <div className="sg-chips days">
                  {Array.from({ length: dayCount }, (_, index) => index + 1).map((day) => (
                    <button type="button" key={day} className={entry.day === day ? 'sg-on' : ''} onClick={() => onChange({ ...entry, day, step: 'qty', error: '' })}>{day}</button>
                  ))}
                </div>
              ) : (
                <p className="sg-date-wait">{entry.year ? 'Choose the month first.' : 'Choose the year first.'}</p>
              )}
            </div>
          </>
        )}
        {entry.step === 'qty' && (
          <>
            <div className="sg-step">
              <span>{entry.day ? showDate(entry.year + '-' + String(entry.month).padStart(2, '0') + '-' + String(entry.day).padStart(2, '0')) : 'No expiry'}</span>
              <button className="sg-btn sg-btn-navy" type="button" onClick={() => onChange({ ...entry, year: null, month: null, day: null, step: 'year', error: '' })}>Change date</button>
            </div>
            <div className="sg-qtyrow">
              <button type="button" onClick={() => changeQty(-1)}>-</button>
              <strong>{entry.quantity}</strong>
              <button type="button" onClick={() => changeQty(1)}>+</button>
            </div>
            <div className="sg-keys">
              {['1', '2', '3', '4', '5', '6', '7', '8', '9', 'C', '0', 'B'].map((key) => (
                <button type="button" key={key} onClick={() => pressQty(key)}>{key === 'B' ? '⌫' : key === 'C' ? 'Clear' : key}</button>
              ))}
            </div>
          </>
        )}
        <div className="sg-actions">
          <button className="sg-btn sg-btn-navy" type="button" onClick={onClose}>Cancel</button>
          {entry.itemId && <button className="sg-btn sg-btn-red" type="button" disabled={busy} onClick={onRemove}>Remove</button>}
          {entry.step === 'qty' && <button className="sg-btn sg-btn-green" type="button" disabled={busy} onClick={onSave}>{entry.itemId ? 'Save' : 'Add'}</button>}
        </div>
      </div>
    </div>
  );
}
