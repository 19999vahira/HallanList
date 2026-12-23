export function rewriteLegacyHtml(html) {
  return html
    .replaceAll('../assets/', '/assets/')
    .replaceAll('href="../"', 'href="/"')
    .replaceAll('href="../rota/schedule.html"', 'href="/rota/schedule"')
    .replaceAll('href="clockin.html"', 'href="/rota/clock"')
    .replaceAll("window.location.href = 'schedule.html'", "window.location.assign('/rota/schedule')")
    .replaceAll("window.location.href = 'index.html'", "window.location.assign('/rota')")
    .replaceAll("window.location.href = 'clockin.html'", "window.location.assign('/rota/clock')");
}

function collectOpenInits(source) {
  const map = {};
  const re = /(?:^|\n)(?:async\s+)?function\s+(open[A-Za-z0-9_]*)\s*\(\s*\)\s*\{/g;
  let match;
  while ((match = re.exec(source))) {
    const name = match[1];
    if (/Modal|Pdf/.test(name)) continue;
    const slice = source.slice(match.index, match.index + 700);
    const shown = slice.match(/showView\('([^']+)'\)/);
    if (!shown || map[shown[1]]) continue;
    map[shown[1]] = name;
  }
  return map;
}

function loadExternalScript(src) {
  return new Promise((resolve) => {
    if (document.querySelector('script[data-hallan-src="' + src + '"]')) {
      resolve();
      return;
    }
    const script = document.createElement('script');
    script.src = src;
    script.dataset.hallanSrc = src;
    script.onload = () => resolve();
    script.onerror = () => resolve();
    document.head.appendChild(script);
  });
}

export function createLegacyPortal(config) {
  const state = {
    ready: false,
    booting: null,
    pending: null,
    readyWaiters: [],
    stamp: null,
    inits: {},
    host: null,
    style: null,
    navigate: null,
    visible: false,
    views: [],
    parents: new Map(),
    pool: null,
  };

  function currentPath() {
    const path = window.location.pathname;
    return path.length > 1 && path.endsWith('/') ? path.slice(0, -1) : path;
  }

  function go(path) {
    if (!state.navigate || !path) return;
    if (currentPath() === path) return;
    state.navigate(path);
  }

  function moveView(id) {
    const node = state.host && state.host.querySelector('#' + CSS.escape(id));
    if (!node) return;
    for (const view of state.views) {
      if (view === node) continue;
      view.classList.remove('active');
      if (state.pool && view.parentElement !== state.pool) state.pool.appendChild(view);
    }
    const parent = state.parents.get(id);
    if (parent) parent.appendChild(node);
    node.classList.add('active');
    if (config.onPresent) config.onPresent(id, state.host);
    window.scrollTo(0, 0);
  }

  function presentNow(id, fromRoute) {
    if (fromRoute && state.stamp === id) {
      state.stamp = null;
      return;
    }
    if (fromRoute && typeof window.__hallanCleanup === 'function') window.__hallanCleanup(id);
    if (config.kind !== 'document') moveView(id);
    if (!fromRoute) {
      state.stamp = id;
      go(config.pathForId(id));
      return;
    }
    const name = state.inits[id];
    const fn = name && window[name];
    if (typeof fn === 'function') {
      try {
        const result = fn();
        if (result && typeof result.then === 'function') result.catch((err) => console.error(err));
      } catch (err) {
        console.error(err);
      }
    }
  }

  function present(id, fromRoute) {
    if (!state.ready) {
      state.pending = { id, fromRoute };
      return;
    }
    presentNow(id, fromRoute);
  }

  function flush() {
    if (!state.pending) return;
    const job = state.pending;
    state.pending = null;
    presentNow(job.id, job.fromRoute);
  }

  async function ensure() {
    if (state.ready) return;
    if (state.booting) return state.booting;
    state.booting = boot();
    return state.booting;
  }

  async function boot() {
    const htmlUrl = config.htmlUrl + (config.htmlUrl.includes('?') ? '&' : '?') + 'v=20261223';
    const response = await fetch(htmlUrl, { cache: 'no-store' });
    if (!response.ok) throw new Error('Could not load ' + config.htmlUrl);
    const html = rewriteLegacyHtml(await response.text());
    const doc = new DOMParser().parseFromString(html, 'text/html');

    const style = document.createElement('style');
    style.dataset.legacy = config.id;
    style.disabled = !state.visible;
    style.textContent = [...doc.querySelectorAll('style')].map((node) => node.textContent).join('\n');
    document.head.appendChild(style);
    state.style = style;

    const host = document.createElement('div');
    host.id = 'hallan-legacy-' + config.id;
    host.hidden = !state.visible;
    const body = doc.body.cloneNode(true);
    body.querySelectorAll('script').forEach((node) => node.remove());
    host.append(...body.childNodes);
    document.body.appendChild(host);
    state.host = host;

    if (config.kind !== 'document') {
      const pool = document.createElement('div');
      pool.id = 'hallan-pool-' + config.id;
      pool.hidden = true;
      host.appendChild(pool);
      state.pool = pool;
      const views = [...host.querySelectorAll('.view')].filter((node) => node.id && node.id.startsWith('view-'));
      state.views = views;
      views.forEach((view) => state.parents.set(view.id, view.parentElement));
      views.forEach((view) => pool.appendChild(view));
    }

    const external = [...doc.querySelectorAll('script[src]')].map((node) => node.getAttribute('src')).filter(Boolean);
    for (const src of external) await loadExternalScript(src);

    window.__hallanPresent = (id) => present(id, false);
    if (config.beforeScripts) config.beforeScripts();

    const inline = [...doc.querySelectorAll('script:not([src])')]
      .map((node) => node.textContent.replace(/\r\n/g, '\n'))
      .filter((text) => text.trim() && !(text.includes('serviceWorker.register') && text.length < 500));

    inline.forEach((text, index) => {
      const patched = config.patchScript ? config.patchScript(text, index) : text;
      if (config.kind !== 'document') Object.assign(state.inits, collectOpenInits(patched));
      const script = document.createElement('script');
      script.dataset.legacy = config.id;
      script.textContent = patched;
      document.body.appendChild(script);
    });

    if (config.onReady) config.onReady(host);
    state.ready = true;
    flush();
    const waiters = state.readyWaiters.splice(0);
    waiters.forEach((fn) => fn());
  }

  return {
    id: config.id,
    ensure,
    present,
    show() {
      state.visible = true;
      if (state.host) state.host.hidden = false;
      if (state.style) state.style.disabled = false;
    },
    hide() {
      state.visible = false;
      if (state.host) state.host.hidden = true;
      if (state.style) state.style.disabled = true;
    },
    setNavigate(fn) {
      state.navigate = fn;
    },
    markNavigated(token) {
      state.stamp = token;
    },
    consumeStamp(token) {
      if (state.stamp !== token) return false;
      state.stamp = null;
      return true;
    },
    whenReady(fn) {
      if (state.ready) fn();
      else state.readyWaiters.push(fn);
    },
    go,
  };
}
