/* =====================================================================
   Site Plan Solver — sign-in gate (Cloudflare Pages Functions)

   Every request to the site passes through here first. Nobody sees the
   app until they sign in with an email and password from the USERS list.

   USERS is set in the Cloudflare dashboard:
     Workers & Pages › site-plan-solver › Settings › Variables and Secrets
   One person per entry, entries separated by semicolons (;):
     email, password, expiry
   The expiry date (YYYY-MM-DD) is optional; leave it out for no end date.
   Example:
     ali@msceb.com, Sunset-2027, 2027-06-30; sara@msceb.com, Plot#44
   After changing USERS, redeploy (Deployments › ⋯ › Retry deployment).

   Removing a person, changing their password or letting their expiry
   pass locks them out on their next click, even if they are signed in.
   ===================================================================== */

const COOKIE = 'sps_session';
const SESSION_DAYS = 7;
const TZ = '+03:00';                 // licence dates end at midnight, Bahrain time
const OPEN = new Set(['/msceb-logo.png']);   // files the sign-in page itself shows

export async function onRequest(ctx) {
  const { request, env } = ctx;
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === '/robots.txt') {
    return new Response('User-agent: *\nDisallow: /\n', { headers: { 'content-type': 'text/plain' } });
  }
  if (OPEN.has(path)) return ctx.next();

  const users = parseUsers(env.USERS);
  if (!users.size) {
    return page(loginHtml({ error: 'Sign-in is not set up yet. Ask the site owner to add users.', locked: true }), 503);
  }

  if (path === '/logout') return redirect('/login', clearCookie());

  if (path === '/login' && request.method === 'POST') {
    return signIn(request, url, users, env);
  }

  const session = await readSession(request, users, env);

  if (path === '/login') {
    if (session.ok) return redirect(safeNext(url.searchParams.get('next')));
    return page(loginHtml({ next: url.searchParams.get('next'), error: session.reason }), 200, session.cookie ? clearCookie() : null);
  }

  if (path === '/auth/me') {
    return session.ok
      ? json({ email: session.email, licence: session.until || null })
      : json({ error: 'signed out' }, 401);
  }

  if (!session.ok) {
    if (request.method === 'GET' || request.method === 'HEAD') {
      const next = path === '/' && !url.search ? '' : '?next=' + encodeURIComponent(path + url.search);
      return redirect('/login' + next, session.cookie ? clearCookie() : null);
    }
    return new Response('Sign in required', { status: 401 });
  }

  const res = await ctx.next();
  const out = new Response(res.body, res);
  out.headers.set('Cache-Control', 'private, no-cache');
  out.headers.set('X-Robots-Tag', 'noindex, nofollow');
  return out;
}

/* ---------- users and licences ---------- */

function parseUsers(raw) {
  const map = new Map();
  for (const entry of String(raw || '').split(/[;\n]+/)) {
    const parts = entry.split(',').map(s => s.trim());
    if (parts.length < 2 || !parts[0]) continue;
    let until = '';
    if (parts.length >= 3 && /^\d{4}-\d{2}-\d{2}$/.test(parts[parts.length - 1])) until = parts.pop();
    const email = parts.shift().toLowerCase();
    const password = parts.join(',');          // a password may itself contain commas
    if (!password) continue;
    const ends = until ? Date.parse(until + 'T23:59:59' + TZ) : Infinity;
    map.set(email, { email, password, until, ends: Number.isNaN(ends) ? Infinity : ends });
  }
  return map;
}

function expired(user) { return Date.now() > user.ends; }

function niceDate(iso) {
  const d = new Date(iso + 'T12:00:00Z');
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
}

/* ---------- sign in ---------- */

async function signIn(request, url, users, env) {
  const origin = request.headers.get('Origin');
  if (origin && origin !== url.origin) return new Response('Forbidden', { status: 403 });

  let form;
  try { form = await request.formData(); } catch { form = new FormData(); }
  const email = String(form.get('email') || '').trim().toLowerCase();
  const password = String(form.get('password') || '');
  const next = String(form.get('next') || '');

  const user = users.get(email);
  const good = user ? await same(password, user.password) : (await same(password, 'x'), false);
  if (!good) {
    await sleep(900);                          // slows down password guessing
    return page(loginHtml({ email, next, error: 'That email and password don’t match. Check both and try again.' }), 401);
  }
  if (expired(user)) {
    return page(loginHtml({ email, next, error: `Your licence ended on ${niceDate(user.until)}. Contact Gouse Shaik to renew it.` }), 403);
  }

  const exp = Math.min(Date.now() + SESSION_DAYS * 864e5, user.ends);
  const token = await makeToken(user, exp, env);
  const maxAge = Math.max(60, Math.floor((exp - Date.now()) / 1000));
  return redirect(safeNext(next), `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`);
}

async function readSession(request, users, env) {
  const m = (request.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([^;]+)'));
  if (!m) return { ok: false };
  const fail = reason => ({ ok: false, cookie: true, reason });
  const [body, sig] = m[1].split('.');
  let data;
  try { data = JSON.parse(fromB64(body)); } catch { return fail(''); }
  const user = users.get(String(data.e || ''));
  if (!user) return fail('Your access has been removed. Contact Gouse Shaik if you think this is a mistake.');
  if (!sig || sig !== await sign(body, user, env)) return fail('Please sign in again.');
  if (expired(user)) return fail(`Your licence ended on ${niceDate(user.until)}. Contact Gouse Shaik to renew it.`);
  if (!(data.x > Date.now())) return fail('Your session has ended. Please sign in again.');
  return { ok: true, email: user.email, until: user.until };
}

/* ---------- tokens ----------
   A session is signed with a key made from the person's own password
   (plus SESSION_SECRET if one is set), so changing a password signs that
   person out everywhere and nobody can forge a session without it. */

async function makeToken(user, exp, env) {
  const body = toB64(JSON.stringify({ e: user.email, x: exp }));
  return body + '.' + await sign(body, user, env);
}

async function sign(body, user, env) {
  const enc = new TextEncoder();
  const keyBytes = await crypto.subtle.digest('SHA-256', enc.encode(`${env.SESSION_SECRET || ''}|${user.email}|${user.password}`));
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, enc.encode(body));
  return bytesB64(new Uint8Array(mac));
}

async function same(a, b) {
  const enc = new TextEncoder();
  const [x, y] = await Promise.all([a, b].map(s => crypto.subtle.digest('SHA-256', enc.encode(s))));
  const p = new Uint8Array(x), q = new Uint8Array(y);
  let d = 0;
  for (let i = 0; i < p.length; i++) d |= p[i] ^ q[i];
  return d === 0;
}

const toB64 = s => bytesB64(new TextEncoder().encode(s));
const bytesB64 = u => btoa(String.fromCharCode(...u)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64 = s => new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)));
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---------- responses ---------- */

function safeNext(n) {
  n = String(n || '');
  return n.startsWith('/') && !n.startsWith('//') && !n.startsWith('/\\') && !n.startsWith('/login') ? n : '/';
}

function redirect(to, cookie) {
  const h = new Headers({ Location: to, 'Cache-Control': 'no-store' });
  if (cookie) h.append('Set-Cookie', cookie);
  return new Response(null, { status: 303, headers: h });
}

function clearCookie() { return `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`; }

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', 'Cache-Control': 'no-store' } });
}

function page(html, status = 200, cookie) {
  const h = new Headers({
    'content-type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Robots-Tag': 'noindex, nofollow',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
  });
  if (cookie) h.append('Set-Cookie', cookie);
  return new Response(html, { status, headers: h });
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ---------- the sign-in page ---------- */

const SEAL = 'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjE2OCAxNjggODY0IDg2NCIgd2lkdGg9IjUxMiIgaGVpZ2h0PSI1MTIiPjxkZWZzPjxsaW5lYXJHcmFkaWVudCBpZD0iZ29sZCIgeDE9IjAiIHkxPSIwIiB4Mj0iMSIgeTI9IjEiPjxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iI2Y3ZTdhNiIvPjxzdG9wIG9mZnNldD0iLjM1IiBzdG9wLWNvbG9yPSIjZDRhODQzIi8+PHN0b3Agb2Zmc2V0PSIuNiIgc3RvcC1jb2xvcj0iI2ZmZjFiOCIvPjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iI2E4N2IyNSIvPjwvbGluZWFyR3JhZGllbnQ+CjxyYWRpYWxHcmFkaWVudCBpZD0iYmciIGN4PSI1MCUiIGN5PSI0MCUiIHI9Ijc1JSI+PHN0b3Agb2Zmc2V0PSIwIiBzdG9wLWNvbG9yPSIjMTYyNDNmIi8+PHN0b3Agb2Zmc2V0PSIxIiBzdG9wLWNvbG9yPSIjMDcwYjE2Ii8+PC9yYWRpYWxHcmFkaWVudD4KPHBhdGggaWQ9InRvcCIgZD0iTSA2MDAgNjAwIG0gLTMzMCAwIGEgMzMwIDMzMCAwIDEgMSA2NjAgMCIvPjxwYXRoIGlkPSJib3QiIGQ9Ik0gNjAwIDYwMCBtIC0zNzIgMCBhIDM3MiAzNzIgMCAwIDAgNzQ0IDAiLz48L2RlZnM+CjxjaXJjbGUgY3g9IjYwMCIgY3k9IjYwMCIgcj0iNDMyIiBmaWxsPSJ1cmwoI2JnKSIvPgo8Y2lyY2xlIGN4PSI2MDAiIGN5PSI2MDAiIHI9IjQyMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJ1cmwoI2dvbGQpIiBzdHJva2Utd2lkdGg9IjEwIi8+CjxjaXJjbGUgY3g9IjYwMCIgY3k9IjYwMCIgcj0iNDAwIiBmaWxsPSJub25lIiBzdHJva2U9InVybCgjZ29sZCkiIHN0cm9rZS13aWR0aD0iMiIvPgo8Y2lyY2xlIGN4PSI2MDAiIGN5PSI2MDAiIHI9IjI1MCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJ1cmwoI2dvbGQpIiBzdHJva2Utd2lkdGg9IjIiLz4KPGNpcmNsZSBjeD0iNjAwIiBjeT0iNjAwIiByPSIyMzYiIGZpbGw9Im5vbmUiIHN0cm9rZT0idXJsKCNnb2xkKSIgc3Ryb2tlLXdpZHRoPSI4Ii8+Cjx0ZXh0IGZvbnQtZmFtaWx5PSJJbnRlciwgU2Vnb2UgVUksIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXdlaWdodD0iNjAwIiBmb250LXNpemU9IjYyIiBsZXR0ZXItc3BhY2luZz0iMzAiIGZpbGw9InVybCgjZ29sZCkiPjx0ZXh0UGF0aCBocmVmPSIjdG9wIiBzdGFydE9mZnNldD0iNTAlIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIj5HT1VTRSBTSEFJSzwvdGV4dFBhdGg+PC90ZXh0Pgo8dGV4dCBmb250LWZhbWlseT0iSW50ZXIsIFNlZ29lIFVJLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC13ZWlnaHQ9IjUwMCIgZm9udC1zaXplPSIzMCIgbGV0dGVyLXNwYWNpbmc9IjE2IiBmaWxsPSIjYzliMjdhIj48dGV4dFBhdGggaHJlZj0iI2JvdCIgc3RhcnRPZmZzZXQ9IjUwJSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZG9taW5hbnQtYmFzZWxpbmU9ImhhbmdpbmciPkVYQ0VMTEVOQ0UgwrcgVklTSU9OIMK3IElOVEVHUklUWTwvdGV4dFBhdGg+PC90ZXh0Pgo8cG9seWdvbiBwb2ludHM9IjI1MCw2MDAgMjYyLDU4OCAyNzQsNjAwIDI2Miw2MTIiIGZpbGw9InVybCgjZ29sZCkiLz48cG9seWdvbiBwb2ludHM9IjkyNiw2MDAgOTM4LDU4OCA5NTAsNjAwIDkzOCw2MTIiIGZpbGw9InVybCgjZ29sZCkiLz4KPHRleHQgeD0iNjAwIiB5PSI2NzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtZmFtaWx5PSJJbnRlciBEaXNwbGF5LCBJbnRlciwgU2Vnb2UgVUksIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXdlaWdodD0iODAwIiBmb250LXNpemU9IjIxMCIgbGV0dGVyLXNwYWNpbmc9Ii02IiBmaWxsPSJ1cmwoI2dvbGQpIj5HUzwvdGV4dD4KPGxpbmUgeDE9IjQ3MCIgeTE9IjcxMiIgeDI9IjczMCIgeTI9IjcxMiIgc3Ryb2tlPSJ1cmwoI2dvbGQpIiBzdHJva2Utd2lkdGg9IjMiLz4KPHRleHQgeD0iNjAwIiB5PSI3NjAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtZmFtaWx5PSJJbnRlciwgU2Vnb2UgVUksIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXdlaWdodD0iNDAwIiBmb250LXNpemU9IjI2IiBsZXR0ZXItc3BhY2luZz0iMTIiIGZpbGw9IiNjOWIyN2EiPkVTVC4gMjAyNjwvdGV4dD4KPC9zdmc+';

function loginHtml({ email = '', next = '', error = '', locked = false } = {}) {
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Sign in · Site Plan Solver</title>
<link rel="icon" href="${SEAL}">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@600;700&family=Nunito+Sans:opsz,wght@6..12,400;6..12,600;6..12,700&display=swap" rel="stylesheet">
<style>
:root{--bg:#fff7f1;--card:#fff;--ink:#3a1d16;--muted:#7b5b50;--faint:#b0948a;--line:#f1ddd4;--line-strong:#e3c2b5;--accent:#ec4560;--accent-2:#f7941d;--title:#c3282f;--err:#c81e3a;--err-soft:#fde2e4;
--rainbow:linear-gradient(90deg,#ec4560 0%,#f7941d 38%,#29a39b 72%,#7cc26b 100%);--sans:"Nunito Sans",system-ui,"Segoe UI",Roboto,sans-serif;--display:"Rajdhani","Segoe UI",system-ui,sans-serif;color-scheme:light}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{font:15px/1.5 var(--sans);color:var(--ink);background:var(--bg);background-image:radial-gradient(1100px 520px at 88% -8%,#ffe0cc 0%,transparent 62%),radial-gradient(900px 520px at -5% 105%,#ffeedd 0%,transparent 60%);
display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:32px 16px}
.bar{position:fixed;inset:0 0 auto 0;height:5px;background:var(--rainbow)}
.card{width:100%;max-width:420px;background:var(--card);border:1px solid var(--line);border-radius:18px;box-shadow:0 1px 2px rgba(120,60,40,.06),0 18px 50px rgba(120,60,40,.12);padding:34px 32px 28px;position:relative;overflow:hidden}
.card::before{content:"";position:absolute;inset:0 0 auto 0;height:4px;background:var(--rainbow)}
.seal{display:block;width:92px;height:92px;margin:0 auto 14px;filter:drop-shadow(0 6px 14px rgba(7,11,22,.25))}
.kicker{text-align:center;font:700 11.5px var(--sans);letter-spacing:.14em;text-transform:uppercase;color:var(--accent-2)}
h1{margin:2px 0 4px;text-align:center;font:700 38px/1.05 var(--display);color:var(--title);letter-spacing:.01em}
.sub{margin:0 0 22px;text-align:center;color:var(--muted);font-size:14px}
label{display:block;font-weight:700;font-size:13px;margin:0 0 6px}
.field{margin-bottom:16px;position:relative}
input{width:100%;font:15px var(--sans);color:var(--ink);background:#fffdfb;border:1.5px solid var(--line-strong);border-radius:10px;padding:11px 13px;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 4px rgba(236,69,96,.14)}
.pw input{padding-right:64px}
.peek{position:absolute;right:6px;bottom:6px;border:0;background:transparent;color:var(--accent);font:700 12.5px var(--sans);padding:7px 9px;border-radius:7px;cursor:pointer}
.peek:hover{background:#ffe6e2}
.go{width:100%;margin-top:6px;border:0;border-radius:11px;padding:13px 16px;font:700 16px var(--sans);color:#fff;cursor:pointer;background:linear-gradient(90deg,#ec4560,#f7941d);box-shadow:0 8px 20px rgba(236,69,96,.28);transition:transform .1s,filter .15s}
.go:hover{filter:brightness(1.05)}.go:active{transform:translateY(1px)}
.go[disabled]{opacity:.55;cursor:not-allowed}
.err{margin:0 0 18px;padding:11px 13px;border-radius:10px;background:var(--err-soft);color:var(--err);font-size:13.5px;font-weight:600;border:1px solid #f7c3c9}
.help{margin:20px 0 0;padding-top:16px;border-top:1px solid var(--line);text-align:center;font-size:13px;color:var(--muted)}
.help b{color:var(--ink)}
.foot{margin-top:22px;display:flex;flex-direction:column;align-items:center;gap:8px;color:var(--faint);font-size:12px}
.foot img{height:34px;width:auto;opacity:.9}
</style></head>
<body>
<div class="bar"></div>
<main class="card">
  <img class="seal" src="${SEAL}" alt="Gouse Shaik seal">
  <div class="kicker">MSCEB · BIM Structural Department</div>
  <h1>Site Plan Solver</h1>
  <p class="sub">Sign in with the email and password you were given.</p>
  ${error ? `<p class="err" role="alert">${esc(error)}</p>` : ''}
  <form method="post" action="/login" autocomplete="on">
    <input type="hidden" name="next" value="${esc(next)}">
    <div class="field"><label for="email">Email</label>
      <input id="email" name="email" type="email" inputmode="email" autocomplete="username" required value="${esc(email)}" ${email ? '' : 'autofocus'} ${locked ? 'disabled' : ''}></div>
    <div class="field pw"><label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required ${email ? 'autofocus' : ''} ${locked ? 'disabled' : ''}>
      <button class="peek" type="button" id="peek" aria-label="Show password">Show</button></div>
    <button class="go" type="submit" ${locked ? 'disabled' : ''}>Sign in</button>
  </form>
  <p class="help">No account, or licence ended?<br>Contact <b>Gouse Shaik</b>, BIM Manager · MSCEB</p>
</main>
<div class="foot"><img src="/msceb-logo.png" alt="MSCEB"><span>© ${new Date().getUTCFullYear()} Gouse Shaik · Bahrain</span></div>
<script>
document.getElementById('peek').onclick=function(){var p=document.getElementById('password'),s=p.type==='password';p.type=s?'text':'password';this.textContent=s?'Hide':'Show';this.setAttribute('aria-label',s?'Hide password':'Show password')};
</script>
</body></html>`;
}
