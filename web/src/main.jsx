import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

let csrf = '';
async function api(method, path, body) {
  const r = await fetch(path, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF-Token': csrf } : {}) }, body: method === 'GET' ? undefined : JSON.stringify(body || {}) });
  const data = await r.json().catch(() => ({}));
  if (data.csrf) csrf = data.csrf;
  if (data.me?.csrf) csrf = data.me.csrf;
  if (!r.ok) throw new Error(data.error || 'Something went wrong.');
  return data;
}
const when = (t) => (t ? new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');

function Field({ label, ...p }) { return <label className="field">{label}<input {...p} /></label>; }
function Msg({ m }) { return m ? <p className={m.ok ? 'ok' : 'err'} role="status">{m.text}</p> : null; }

function SignIn({ onIn }) {
  const reset = (window.location.hash.match(/#reset=([\w-]+)/) || [])[1];
  const [mode, setMode] = useState(reset ? 'reset' : 'in');
  const [f, setF] = useState({ username: '', email: '', password: '', code: '', who: '' });
  const [m, setM] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const go = (fn) => async (e) => { e.preventDefault(); setM(null); try { await fn(); } catch (err) { setM({ text: err.message }); } };
  return (
    <div className="card narrow">
      <h1>🔐 AuthGuard</h1>
      {mode === 'in' && <form onSubmit={go(async () => { const r = await api('POST', '/api/login', { username: f.username, password: f.password }); r.mfa ? setMode('mfa') : onIn(r.me); })}>
        <Field label="Username or email" value={f.username} onChange={set('username')} autoComplete="username" required />
        <Field label="Password" type="password" value={f.password} onChange={set('password')} autoComplete="current-password" required />
        <button className="primary">Sign in</button>
        <p className="links"><a href="#" onClick={(e) => { e.preventDefault(); setMode('up'); }}>Create an account</a> · <a href="#" onClick={(e) => { e.preventDefault(); setMode('forgot'); }}>Forgot your password?</a></p>
      </form>}
      {mode === 'mfa' && <form onSubmit={go(async () => onIn((await api('POST', '/api/login/mfa', { code: f.code })).me))}>
        <p>Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
        <Field label="Code" value={f.code} onChange={set('code')} autoComplete="one-time-code" inputMode="text" autoFocus required />
        <button className="primary">Continue</button>
      </form>}
      {mode === 'up' && <form onSubmit={go(async () => { await api('POST', '/api/register', f); setMode('in'); setM({ ok: true, text: 'Account created. Sign in.' }); })}>
        <Field label="Username" value={f.username} onChange={set('username')} autoComplete="username" required />
        <Field label="Email" type="email" value={f.email} onChange={set('email')} autoComplete="email" required />
        <Field label="Password (12 characters or more; a few unrelated words work well)" type="password" value={f.password} onChange={set('password')} autoComplete="new-password" minLength={12} required />
        <button className="primary">Create account</button>
        <p className="links"><a href="#" onClick={(e) => { e.preventDefault(); setMode('in'); }}>I have an account</a></p>
      </form>}
      {mode === 'forgot' && <form onSubmit={go(async () => setM({ ok: true, text: (await api('POST', '/api/password/forgot', { who: f.who })).message }))}>
        <Field label="Username or email" value={f.who} onChange={set('who')} required />
        <button className="primary">Email me a reset link</button>
        <p className="links"><a href="#" onClick={(e) => { e.preventDefault(); setMode('in'); }}>Back to sign in</a></p>
      </form>}
      {mode === 'reset' && <form onSubmit={go(async () => { await api('POST', '/api/password/reset', { token: reset, password: f.password }); window.location.hash = ''; setMode('in'); setM({ ok: true, text: 'Password changed. Sign in with the new one.' }); })}>
        <Field label="New password" type="password" value={f.password} onChange={set('password')} autoComplete="new-password" minLength={12} required />
        <button className="primary">Save my new password</button>
      </form>}
      <Msg m={m} />
    </div>
  );
}

function Account({ me, refresh }) {
  const [setup, setSetup] = useState(null);
  const [codes, setCodes] = useState(null);
  const [code, setCode] = useState('');
  const [pw, setPw] = useState({ current: '', password: '' });
  const [sessions, setSessions] = useState([]);
  const [m, setM] = useState(null);
  const loadSessions = () => api('GET', '/api/sessions').then((r) => setSessions(r.sessions)).catch(() => {});
  useEffect(() => { loadSessions(); }, []);
  const go = (fn) => async (e) => { e?.preventDefault(); setM(null); try { await fn(); } catch (err) { setM({ text: err.message }); } };
  return (
    <div className="grid">
      <section className="card">
        <h2>Two-step sign-in</h2>
        {me.mfa ? <><p className="ok">On. {me.recoveryLeft} recovery codes left.</p>
          <button onClick={go(async () => { const p = window.prompt('Your password, to make new recovery codes'); if (p) setCodes((await api('POST', '/api/mfa/recovery', { password: p })).recoveryCodes); })}>New recovery codes</button>
          {me.role !== 'admin' && <button onClick={go(async () => { const p = window.prompt('Your password, to turn two-step sign-in off'); if (p) { await api('POST', '/api/mfa/off', { password: p }); refresh(); } })}>Turn it off</button>}</>
          : !setup ? <><p>Add a code from an authenticator app (Microsoft Authenticator, Google Authenticator, Authy) to your password.</p><button className="primary" onClick={go(async () => setSetup(await api('POST', '/api/mfa/start')))}>Set it up</button></>
          : <form onSubmit={go(async () => { setCodes((await api('POST', '/api/mfa/confirm', { code })).recoveryCodes); setSetup(null); refresh(); })}>
            <p>In your app, add an account with this key (or open the link on your phone):</p>
            <code className="secret">{setup.secret.match(/.{1,4}/g).join(' ')}</code>
            <p className="small"><a href={setup.uri}>Open in my authenticator app</a></p>
            <Field label="Then type the 6-digit code it shows" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" required />
            <button className="primary">Turn it on</button>
          </form>}
        {codes && <div className="codes"><p><b>Recovery codes.</b> Each works once, if you lose your phone. Save them somewhere safe now; they won't be shown again.</p><ol>{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ol><button onClick={() => setCodes(null)}>I've saved them</button></div>}
      </section>
      <section className="card">
        <h2>Change password</h2>
        <form onSubmit={go(async () => { await api('POST', '/api/password', pw); setPw({ current: '', password: '' }); setM({ ok: true, text: 'Password changed. Your other sessions were signed out.' }); loadSessions(); })}>
          <Field label="Current password" type="password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} autoComplete="current-password" required />
          <Field label="New password" type="password" value={pw.password} onChange={(e) => setPw({ ...pw, password: e.target.value })} autoComplete="new-password" minLength={12} required />
          <button className="primary">Change it</button>
        </form>
      </section>
      <section className="card wide">
        <h2>Where you're signed in</h2>
        <table><thead><tr><th>Device</th><th>Address</th><th>Signed in</th><th>Last active</th><th /></tr></thead>
          <tbody>{sessions.map((s) => <tr key={s.id}><td>{s.agent || 'Unknown'}{s.current && <b> (this one)</b>}</td><td>{s.ip}</td><td>{when(s.created)}</td><td>{when(s.lastSeen)}</td>
            <td>{!s.current && <button onClick={go(async () => { await api('POST', '/api/sessions/revoke', { id: s.id }); loadSessions(); })}>Sign out</button>}</td></tr>)}</tbody></table>
        {sessions.length > 1 && <button onClick={go(async () => { await api('POST', '/api/sessions/revoke', { id: 'others' }); loadSessions(); })}>Sign out everywhere else</button>}
      </section>
      <Msg m={m} />
    </div>
  );
}

function Admin({ me }) {
  const [users, setUsers] = useState([]);
  const [events, setEvents] = useState([]);
  const [filter, setFilter] = useState('');
  const [m, setM] = useState(null);
  const load = () => Promise.all([api('GET', '/api/admin/users'), api('GET', '/api/admin/audit')]).then(([u, a]) => { setUsers(u.users); setEvents(a.events); }).catch((e) => setM({ text: e.message }));
  useEffect(() => { load(); }, []);
  const write = me.permissions.includes('users:write');
  const act = async (username, action, role) => { setM(null); try { await api('POST', '/api/admin/users/action', { username, action, role }); load(); } catch (e) { setM({ text: e.message }); } };
  const shown = events.filter((e) => !filter || `${e.event} ${e.actor} ${e.target} ${e.ip}`.toLowerCase().includes(filter.toLowerCase()));
  return (
    <div className="grid">
      <Msg m={m} />
      <section className="card wide">
        <h2>Accounts ({users.length})</h2>
        <div className="scroll"><table><thead><tr><th>User</th><th>Role</th><th>Status</th><th>Two-step</th><th>Last sign-in</th><th>Sessions</th>{write && <th>Actions</th>}</tr></thead>
          <tbody>{users.map((u) => <tr key={u.username}>
            <td><b>{u.username}</b><br /><span className="small">{u.email}</span></td>
            <td>{write ? <select value={u.role} onChange={(e) => act(u.username, 'role', e.target.value)} aria-label={`Role for ${u.username}`}>{['user', 'auditor', 'admin'].map((r) => <option key={r}>{r}</option>)}</select> : u.role}</td>
            <td>{u.disabled ? <span className="tag bad">Disabled</span> : u.locked ? <span className="tag warn">Locked</span> : <span className="tag good">Active</span>}</td>
            <td>{u.mfa ? '✓' : '—'}</td><td>{when(u.lastLogin)}</td><td>{u.sessions}</td>
            {write && <td className="actions">{u.locked && <button onClick={() => act(u.username, 'unlock')}>Unlock</button>}
              <button onClick={() => act(u.username, u.disabled ? 'enable' : 'disable')}>{u.disabled ? 'Enable' : 'Disable'}</button>
              {u.sessions > 0 && <button onClick={() => act(u.username, 'signout')}>Sign out</button>}</td>}
          </tr>)}</tbody></table></div>
      </section>
      <section className="card wide">
        <h2>Audit log</h2>
        <input className="search" type="search" placeholder="Filter by event, user or address" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <div className="scroll"><table><thead><tr><th>When</th><th>Event</th><th>By</th><th>Account</th><th>Address</th><th>Detail</th></tr></thead>
          <tbody>{shown.map((e) => <tr key={e.id} className={/failed|locked|blocked/.test(e.event) ? 'alert' : ''}><td>{when(e.at)}</td><td><code>{e.event}</code></td><td>{e.actor || '—'}</td><td>{e.target}</td><td>{e.ip}</td><td>{e.detail}</td></tr>)}</tbody></table></div>
      </section>
    </div>
  );
}

function App() {
  const [me, setMe] = useState(undefined);
  const [tab, setTab] = useState('account');
  const refresh = () => api('GET', '/api/me').then((r) => setMe(r.me)).catch(() => setMe(null));
  useEffect(() => { refresh(); }, []);
  if (me === undefined) return null;
  if (!me) return <SignIn onIn={setMe} />;
  const admin = me.permissions.includes('users:read');
  return (
    <div className="wrap">
      <header><h1>🔐 AuthGuard</h1><nav>
        <button className={tab === 'account' ? 'on' : ''} onClick={() => setTab('account')}>My account</button>
        {admin && <button className={tab === 'admin' ? 'on' : ''} onClick={() => setTab('admin')}>Admin</button>}
        <button onClick={async () => { await api('POST', '/api/logout'); setMe(null); }}>Sign out</button></nav></header>
      <p className="who">Signed in as <b>{me.username}</b> · {me.role}{me.role === 'admin' && !me.mfa && <span className="err"> · turn on two-step sign-in to open the admin tools</span>}</p>
      {tab === 'account' ? <Account me={me} refresh={refresh} /> : <Admin me={me} />}
    </div>
  );
}
createRoot(document.getElementById('root')).render(<App />);
