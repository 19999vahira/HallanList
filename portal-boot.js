(function () {
  var EPOCH = '2026-12-23-api-host';
  var KEY = 'hallan_portal_cache_epoch';
  var RELOAD_KEY = 'hallan_portal_cache_reload';

  function read(store, key) {
    try { return store.getItem(key); } catch (err) { return null; }
  }

  function write(store, key, value) {
    try { store.setItem(key, value); } catch (err) {}
  }

  function remove(store, key) {
    try { store.removeItem(key); } catch (err) {}
  }

  async function clearCaches() {
    if (!window.caches) return;
    var keys = await caches.keys();
    await Promise.all(keys.map(function (key) { return caches.delete(key); }));
  }

  async function updateWorkers() {
    if (!navigator.serviceWorker) return;
    var regs = await navigator.serviceWorker.getRegistrations();
    await Promise.all(regs.map(function (reg) { return reg.update(); }));
  }

  async function unregisterWorkers() {
    if (!navigator.serviceWorker) return;
    var regs = await navigator.serviceWorker.getRegistrations();
    await Promise.all(regs.map(function (reg) { return reg.unregister(); }));
  }

  window.hallanClearPortalCache = async function (options) {
    var force = options && options.force;
    var unregister = options && options.unregister;
    await clearCaches();
    if (unregister) await unregisterWorkers();
    else await updateWorkers();
    if (force) remove(localStorage, KEY);
  };

  window.__hallanCacheReady = (async function () {
    if (read(localStorage, KEY) === EPOCH) return;
    try {
      await window.hallanClearPortalCache();
    } catch (err) {}
    write(localStorage, KEY, EPOCH);
    if (read(sessionStorage, RELOAD_KEY) !== EPOCH) {
      write(sessionStorage, RELOAD_KEY, EPOCH);
      location.reload();
      return new Promise(function () {});
    }
  })();
})();
