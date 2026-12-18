// Vercel serverless function: user management for Super Admins only.
// Needs env vars: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY (set in Vercel → Settings → Environment Variables)
const U = process.env.SUPABASE_URL, K = process.env.SUPABASE_SERVICE_ROLE_KEY;
const H = { apikey: K, Authorization: 'Bearer ' + K, 'Content-Type': 'application/json' };
const call = (path, method, body) => fetch(U + path, { method, headers: H, body: body ? JSON.stringify(body) : undefined });
const ROLES = ['employee', 'manager', 'super_admin'];

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  try {
    const tok = (req.headers.authorization || '').replace('Bearer ', '');
    const who = await fetch(U + '/auth/v1/user', { headers: { apikey: K, Authorization: 'Bearer ' + tok } }).then(r => r.json());
    if (!who.id) return res.status(401).json({ error: 'Not signed in' });
    const pr = await call(`/rest/v1/profiles?id=eq.${who.id}&select=role`, 'GET').then(r => r.json());
    if (!pr[0] || pr[0].role !== 'super_admin') return res.status(403).json({ error: 'Super admin only' });

    const b = req.body || {}, a = b.action;
    const bad = e => res.status(400).json({ error: e });
    const done = async r => {
      if (r.ok) return res.json({ ok: true });
      const j = await r.json().catch(() => ({}));
      return bad(j.msg || j.message || j.error_description || 'Request failed');
    };
    if (a !== 'create' && !/^[0-9a-f-]{36}$/.test(b.id || '')) return bad('Bad user id');
    if (['delete', 'disable'].includes(a) && b.id === who.id) return bad('You cannot do this to your own account');

    if (a === 'create') {
      if (!b.email || !b.password || b.password.length < 8) return bad('Email and a password of 8+ characters are required');
      if (!ROLES.includes(b.role || 'employee')) return bad('Bad role');
      if (b.agency_id && !/^[0-9a-f-]{36}$/.test(b.agency_id)) return bad('Bad agency');
      const r = await call('/auth/v1/admin/users', 'POST', { email: b.email, password: b.password, email_confirm: true, user_metadata: { name: b.name || undefined } });
      const j = await r.json();
      if (!r.ok) return bad(j.msg || j.message || 'Could not create user');
      return done(await call('/rest/v1/profiles?id=eq.' + j.id, 'PATCH', { role: b.role || 'employee', dept: b.dept || '—', agency_id: b.agency_id || null }));
    }
    if (a === 'reset') {
      if (!b.password || b.password.length < 8) return bad('Password must be 8+ characters');
      return done(await call('/auth/v1/admin/users/' + b.id, 'PUT', { password: b.password }));
    }
    if (a === 'delete') return done(await call('/auth/v1/admin/users/' + b.id, 'DELETE'));
    if (a === 'disable' || a === 'enable') {
      const on = a === 'enable';
      const r = await call('/auth/v1/admin/users/' + b.id, 'PUT', { ban_duration: on ? 'none' : '876000h' });
      if (!r.ok) return done(r);
      return done(await call('/rest/v1/profiles?id=eq.' + b.id, 'PATCH', { active: on }));
    }
    return bad('Unknown action');
  } catch (e) { return res.status(500).json({ error: 'Server error' }); }
};
