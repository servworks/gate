//! Minimal `gate`-native self-service identity portal (works standalone without Kanidm).

use axum::{
    Router,
    http::{HeaderValue, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::get,
};

use crate::server::AppState;

const PORTAL_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gate Self-Service Portal</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 780px; margin: 2rem auto; padding: 0 1rem; color: #111; }
  h1, h2 { margin-top: 1.5rem; }
  section { border: 1px solid #ddd; border-radius: 8px; padding: 1rem; margin: 1rem 0; }
  input, button { padding: 0.5rem; margin: 0.25rem 0; font-size: 0.95rem; }
  input[type=text], input[type=password] { width: 100%; box-sizing: border-box; }
  button { cursor: pointer; }
  button.danger { background: #b00020; color: #fff; border: none; border-radius: 4px; padding: 0.6rem 1rem; }
  pre { background: #f6f6f6; padding: 0.75rem; overflow-x: auto; border-radius: 4px; }
</style>
</head>
<body>
<h1>Gate Identity Portal</h1>
<section>
  <h2>Session</h2>
  <label>Bearer Token (leave blank if authenticated via trusted proxy):
    <input id="tok" type="password" placeholder="Paste gate JWT">
  </label>
  <button onclick="loadAll()">Refresh</button>
  <button class="danger" onclick="revokeAll()">Revoke All My Sessions</button>
  <pre id="whoami">Not loaded</pre>
</section>
<section>
  <h2>Active Tokens</h2>
  <pre id="tokens">[]</pre>
</section>
<section>
  <h2>Mint Scoped Token</h2>
  <input id="mint-name" type="text" placeholder="Token name (e.g. cli-session)">
  <input id="mint-aud" type="text" placeholder="Audiences comma-separated (e.g. silo,bank)">
  <input id="mint-ttl" type="text" placeholder="TTL seconds (default 3600)">
  <button onclick="mintToken()">Mint Token</button>
  <pre id="mint-out"></pre>
</section>
<section>
  <h2>SSH Keys</h2>
  <input id="ssh-label" type="text" placeholder="Key label (e.g. yubikey)">
  <input id="ssh-pub" type="text" placeholder="ssh-ed25519 AAAA... or sk-ssh-ed25519@openssh.com AAAA...">
  <button onclick="addSshKey()">Register SSH Key</button>
  <pre id="ssh-keys">[]</pre>
</section>
<script>
function hdrs() {
  const t = document.getElementById('tok').value.trim();
  const h = { 'Content-Type': 'application/json' };
  if (t) h['Authorization'] = 'Bearer ' + t;
  return h;
}
async function api(method, path, body) {
  const r = await fetch(path, { method, headers: hdrs(), body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  if (!r.ok) throw new Error(r.status + ': ' + text);
  return text ? JSON.parse(text) : null;
}
async function loadAll() {
  try {
    const me = await api('GET', '/api/v1/auth/whoami');
    document.getElementById('whoami').textContent = JSON.stringify(me, null, 2);
    const toks = await api('GET', '/api/v1/tokens');
    document.getElementById('tokens').textContent = JSON.stringify(toks, null, 2);
    const keys = await api('GET', '/api/v1/auth/ssh-keys');
    document.getElementById('ssh-keys').textContent = JSON.stringify(keys, null, 2);
  } catch (e) {
    document.getElementById('whoami').textContent = String(e);
  }
}
async function revokeAll() {
  try {
    const res = await api('POST', '/api/v1/tokens/revoke-all', {});
    document.getElementById('whoami').textContent = JSON.stringify(res, null, 2);
    await loadAll();
  } catch (e) { alert(String(e)); }
}
async function mintToken() {
  try {
    const auds = document.getElementById('mint-aud').value.split(',').map(s => s.trim()).filter(Boolean);
    const ttl = parseInt(document.getElementById('mint-ttl').value, 10) || 3600;
    const name = document.getElementById('mint-name').value.trim() || 'portal-token';
    const body = { name, ttl_seconds: ttl };
    if (auds.length > 0) body.audiences = auds;
    const res = await api('POST', '/api/v1/auth/token', body);
    document.getElementById('mint-out').textContent = JSON.stringify(res, null, 2);
  } catch (e) { document.getElementById('mint-out').textContent = String(e); }
}
async function addSshKey() {
  try {
    const name = document.getElementById('ssh-label').value.trim() || 'portal-key';
    const public_key = document.getElementById('ssh-pub').value.trim();
    await api('POST', '/api/v1/auth/ssh-keys', { name, public_key });
    await loadAll();
  } catch (e) { alert(String(e)); }
}
loadAll();
</script>
</body>
</html>
"#;

pub fn routes() -> Router<AppState> {
    Router::new().route("/portal", get(portal_page))
}

async fn portal_page() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/html; charset=utf-8")],
        PORTAL_HTML,
    )
        .into_response();
    resp.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    resp.headers_mut()
        .insert("x-frame-options", HeaderValue::from_static("DENY"));
    resp
}
