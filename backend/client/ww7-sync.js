// 平板端：登入、改密碼、成績暫存與補傳。
// 每筆成績先存進平板（localStorage），有網路就送；斷線時留著，連線後自動補傳。
// 每筆有自己的 client_id，重送也不會重複記錄。
(function (global) {
  const API = global.WW7_API || 'https://ww7-api.REPLACE.workers.dev';
  const K_AUTH = 'ww7.auth';
  const K_QUEUE = 'ww7.queue';

  function load(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } }
  function save(k, v) { localStorage.setItem(k, JSON.stringify(v)); }
  function uid() { return (crypto.randomUUID ? crypto.randomUUID() : Date.now() + '-' + Math.random().toString(16).slice(2)); }

  async function call(path, opts = {}) {
    const auth = load(K_AUTH, null);
    const headers = { 'Content-Type': 'application/json' };
    if (auth && auth.token) headers.Authorization = 'Bearer ' + auth.token;
    const res = await fetch(API + path, { ...opts, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { const e = new Error(data.error || '連線失敗'); e.status = res.status; throw e; }
    return data;
  }

  const sync = {
    me() { return load(K_AUTH, null); },
    classes() { return call('/api/classes'); },

    async login(cls, seat, pin) {
      const r = await call('/api/login', { method: 'POST', body: JSON.stringify({ class: cls, seat, pin }) });
      save(K_AUTH, { token: r.token, student_id: r.student_id, class: r.class, seat: r.seat });
      sync.flush();
      return r; // r.must_change_pin 為 true 時，畫面要請學生設定新密碼
    },

    changePin(newPin) { return call('/api/me/pin', { method: 'POST', body: JSON.stringify({ new_pin: newPin }) }); },
    progress() { return call('/api/me/progress'); },
    ranking() { return call('/api/kk/ranking'); },

    logout() {
      call('/api/me/logout', { method: 'POST' }).catch(() => {});
      localStorage.removeItem(K_AUTH);
    },

    // type: 'stage' | 'review' | 'kk'；欄位見後端 saveResults
    record(type, fields) {
      const auth = load(K_AUTH, null);
      if (!auth) return;
      const q = load(K_QUEUE, []);
      q.push({ owner: auth.student_id, item: { type, client_id: uid(), done_at: new Date().toISOString(), ...fields } });
      save(K_QUEUE, q);
      sync.flush();
    },

    pending() {
      const auth = load(K_AUTH, null);
      return load(K_QUEUE, []).filter(e => auth && e.owner === auth.student_id).length;
    },

    _busy: false,
    async flush() {
      if (sync._busy || !navigator.onLine) return;
      const auth = load(K_AUTH, null);
      if (!auth) return;
      sync._busy = true;
      try {
        for (;;) {
          const mine = load(K_QUEUE, []).filter(e => e.owner === auth.student_id).slice(0, 100);
          if (!mine.length) break;
          const r = await call('/api/results', { method: 'POST', body: JSON.stringify({ items: mine.map(e => e.item) }) });
          const done = new Set([...(r.accepted || []), ...(r.rejected || []).filter(Boolean)]);
          save(K_QUEUE, load(K_QUEUE, []).filter(e => !done.has(e.item.client_id)));
          if (!done.size) break;
        }
      } catch (e) {
        // 斷線或登入過期：成績留在平板上，之後再送。登入過期時請學生重新登入。
        if (e.status === 401) global.dispatchEvent(new CustomEvent('ww7-login-needed'));
      } finally {
        sync._busy = false;
      }
    },
  };

  global.addEventListener('online', () => sync.flush());
  setInterval(() => sync.flush(), 60000);
  global.WW7Sync = sync;
})(window);
