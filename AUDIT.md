# Audit: ro.place `main.339e40a9.js` (client bundle + live verification)

Scope and limits
- Static review of a minified production bundle (about 4MB, about 1.4MB app code).
- Read in full: app entry/router, GraphQL operations (module 2350), purchase flow, login/forgot-password, seller-account (Roblox cookie) dialogs and reducer, all `message` listeners, all `window.open` / `location.href` / storage calls in app code.
- Not read line by line: remaining page components and all third-party libraries.
- Source maps are not available here, so fixes are written against the likely source. Apply them in the original repo, not the bundle.
- **Live verification** (2 Dec 2026, authorized by the site owner): browser DevTools inspection, Nuclei v3.11.1 scan, and manual GET/POST probes against `api.ro.place`. Items marked VERIFIED were confirmed live. Items marked VERIFY-SERVER still need a server-side code check.

## Security findings

| # | Severity | Status | Finding |
|---|----------|--------|---------|
| S1 | High (design) | | Roblox account secrets sent to the server: username + password (`retrieveAccountCookie`), the `.ROBLOSECURITY` cookie (`addAccountCookie` / `updateAccountCookie`), and the Roblox 2FA setup key (`twoFactorKey`). The cookie is also returned to the browser in `accountData{cookie proxy}`. |
| S2 | High (design) | | Sellers paste live payment secrets into the page: Stripe `sk_live_…` (`enableStripe`, `enableStripeCheckout`), PayPal client secret (`enablePaypal`), VersatilePay API key. |
| S3 | **High** | **VERIFIED** | CORS subdomain reflection + CSRF. The server reflects **any `*.ro.place` subdomain** in `Access-Control-Allow-Origin` with `access-control-allow-credentials: true`. Curl confirmed: `Origin: https://evil.ro.place` → reflected; `Origin: https://evil.com` → not reflected; `Origin: https://evil.place` → not reflected. This means any XSS on any `*.ro.place` subdomain, or a subdomain takeover of a dangling DNS record, gives an attacker full authenticated API access (data exfiltration + state changes). The SSL cert SAN includes `*.ro.place` and `admin.earn.ro.place`. State-changing operations are declared as GraphQL `query` (not `mutation`), and the API executes queries via GET (`GET /graphql?query={__typename}` returns data). The session cookie `RBXSESSION` is **not HttpOnly** (`document.cookie` exposes it). Combined with S5/S8 XSS vectors on the main site (same-site): session theft and data exfiltration. Cross-site CSRF via browser PoC was blocked (SameSite likely Lax by default), limiting the attack to same-site origins. |
| S4 | High | VERIFY-SERVER | Client sends identity and price fields: `customerId`, `userId`, `amount`, `accountId`. **Partial verification**: item purchases use a server-issued `purchaseToken` with no client price field (server-priced, safe). `initiateFundsPurchase` sends client `$amount: Int!`, `$customerId: Long!`, `$sellerId: Long!` — the server must validate these. Fee constants are shipped in the bundle (`REACT_APP_SERVICE_FEE…`), check the server never reads them from the request. |
| S5 | Medium | | Server-supplied URLs are navigated to without checking scheme or host: `window.location.href = redirectUrl` (PayPal, Stripe Checkout, VersatilePay, Whop, Versatile), `window.open(redirectUrl)`, and `<iframe src={redirectUrl}>` for Stripe 3DS. A `javascript:` or attacker URL from a compromised API or MITM becomes XSS or phishing. |
| S6 | Medium | | Stripe 3DS `message` listener (`ze`) never checks `event.origin` or `event.source`. It accepts any window's message that carries the right `paymentIntentId`, and it uses the message's `clientSecret`. Mitigated by server re-verification, but it should not rely on that. |
| S7 | Medium | | Discord OAuth listener (`Lq`) reads `e.data.type` before checking origin, so a `null` payload throws. It has no `.catch`. |
| S8 | Medium | | Admin-controlled banner and toast data (`link`, `secondLink`, `backgroundImgLink`) go straight into `href` and `img src`. A `javascript:` link in a banner is stored XSS if an admin account or the banner source is compromised. |
| S9 | Medium | | `/item/success`, `/funds/success`, `/toy-codes` success UI is driven only by the URL (`?value=`, `?paymentMethod=`). Anyone can link a victim to a page that says "Purchase successful. A trade has been sent." The same `value` is sent to Google Ads as a conversion value (`gtag conversion`), so it is attacker-settable and pollutes conversion data. |
| S10 | Low-Med | | Logout is `window.open("https://api.ro.place/logout")`, a GET in a popup. That is cross-site triggerable (forced logout) and can be popup-blocked. Local user state is not reset. |
| S11 | Low | | `dialogTwoFactorKey` (the Roblox 2FA secret) is never cleared by `CLOSE_DIALOG`, so it stays in the reducer and can be re-sent with the next account added or updated. `twoFactorCode`/`ticket` are not cleared either. |
| S12 | Low | **VERIFIED** | Username enumeration: the raffle endpoint returns `USERNAME_DOES_NOT_EXIST` for unknown usernames. Forgot-password and login also show the server's raw error message, likely differing for known vs unknown users. |
| S13 | Info | **VERIFIED** | Public-by-design identifiers are in the bundle (PayPal client ID, reCAPTCHA site keys, Sentry DSN, Evervault IDs, Castle `pk_`, Intercom app ID). Confirmed not leaks: Stripe `pk_live_` keys and PayPal `clientId` are publishable by design. Check the Sentry DSN has rate limits and allowed-domain rules. Route guards (`allowedAccountType`) are client-only, so the API must enforce them. |
| S14 | **Critical** | **VERIFIED** | No security headers. Nuclei confirmed the API returns **none** of: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy`, `X-Permitted-Cross-Domain-Policies`. The site is frameable (clickjacking) and has no CSP (XSS has no mitigation layer). |
| S15 | High | **VERIFIED** | Deprecated TLS. The server accepts TLS 1.0 and TLS 1.1 with weak cipher suites (`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`). These are deprecated by RFC 8996 and vulnerable to BEAST, POODLE, and downgrade attacks. |
| S16 | Medium | **VERIFIED** | GraphQL alias batching is enabled, allowing brute-force amplification (multiple login attempts or token guesses in a single request via aliased fields). |
| S17 | Low | **VERIFIED** | GraphQL field suggestions enabled (schema information leakage). Multiple undocumented GraphQL endpoints respond: `/graphql/graphql`, `/graphql/api/graphql`, `/graphql/query`. SSL certificate SAN reveals `admin.earn.ro.place` subdomain. |
| S18 | Medium | **VERIFIED** | `EnablePayPal` mutation is mislabeled — it calls `enable2fa(...)` instead of `enablePaypal(...)`. A separate correct `mutation EnablePaypal($clientId,$secret){enablePaypal...}` exists. If the wrong one is called, it silently toggles 2FA instead of configuring PayPal. |

## Bugs

| # | Where | Bug |
|---|-------|-----|
| B1 | `JM` GlobalStyles | `"".concat(fn, "!important")` stringifies a function, so body background and colour CSS is invalid and ignored. |
| B2 | `Lq` | `e.data.type` throws on non-object messages. |
| B3 | `bM` refund | `n.graphQLErrors[0].extensions.code` throws on network errors. Errors shown with `toast.info`. |
| B4 | `NM` | `setState` inside `useMemo`, and stale `itemId` in `k` (not in deps). |
| B5 | checkout | `window.open` after `await` is blocked by Safari. The Versatile error text says "Whop". |
| B6 | storage | Unguarded `localStorage` / `sessionStorage` (theme provider, `user_data`, `sponsorCode`, `last_used_roblox_profile`, `pendingPurchaseValue`) throws in Safari with blocked site data. |
| B7 | `GM` | Intercom session cookie is expired on every load while the user is still `null`, with no path or domain. |
| B8 | `GM` | Reads `window.location.pathname` during render, so the route gate goes stale after client navigation. |
| B9 | `GM` | Maintenance and currency queries have no `.catch`. |
| B10 | purchase fn `C` | `sponsorCode` is removed from `localStorage` after the first attempt, so a 3DS retry loses affiliate attribution. `n.paymentIntent.status` and `s.next_action.type` are dereferenced unguarded. |
| B11 | payment method names | Case-sensitive branches `"PayPal"` vs `"Paypal"` and `"Versatile"` vs `"VersatilePay"` are fragile. A server rename silently falls through to no-op. |
| B12 | login catch | `e.graphQLErrors.length` throws if the error is not an ApolloError. |
| B13 | account dialog `F` | Destructures `t` after an error, so a failed request ends in the `catch` with a confusing message. |
| B14 | misc | `NM` hijacks Cmd/Ctrl+F site-wide. `exact` on RR v6 `<Route>` does nothing. Hard-coded `https://ro.place/` origins. Default sort uses a `value` field the query does not select. |

## Fixes

### S5 / B5: safe navigation for payment redirects
```js
// utils/safeRedirect.js
const ALLOWED_HOSTS = new Set([
  'checkout.stripe.com', 'hooks.stripe.com', 'www.paypal.com',
  // add the exact Whop / VersatilePay / Unlimit checkout hosts you use
]);
export function parseSafeUrl(raw) {
  try {
    const u = new URL(raw, window.location.origin);
    if (u.protocol !== 'https:') return null;
    const ok = u.origin === window.location.origin || ALLOWED_HOSTS.has(u.hostname);
    return ok ? u.href : null;
  } catch { return null; }
}
export function goTo(raw) {
  const href = parseSafeUrl(raw);
  if (!href) throw new Error('Unexpected payment redirect.');
  window.location.assign(href);          // same tab: not blocked by Safari
}
// replace every `window.location.href = redirectUrl` and
// `window.open(redirectUrl, '_blank')` with goTo(redirectUrl)
// iframe: <iframe src={parseSafeUrl(redirectUrl) ?? 'about:blank'}
//          sandbox="allow-scripts allow-forms allow-same-origin" referrerPolicy="no-referrer" />
```

### S6: Stripe 3DS listener
```js
const onMessage = (ev) => {
  if (ev.origin !== window.location.origin) return;           // or the exact return-page origin
  if (ev.source !== iframeRef.current?.contentWindow) return;
  const msg = parseJsonSafe(ev.data);
  if (msg?.name !== '3DS-authentication-complete' || msg.paymentIntentId !== expectedIntent.current) return;
  // do not use msg.clientSecret: keep the clientSecret you already hold from the purchase response
  ...
};
```

### S7 / B2: Discord listener
```js
const onMessage = (e) => {
  if (e.origin !== window.location.origin) return;
  if (e.data?.type !== 'discordAuth' || typeof e.data.code !== 'string') return;
  exchange({ variables: { code: e.data.code } })
    .then(r => { result.current = r.data.getDiscordOAuthData.token; })
    .catch(() => toast.error('Discord authorization failed'));
};
```

### S8: banner and toast links
```js
const safeHref = (u) => /^https?:\/\//i.test(u) ? u : undefined;   // blocks javascript:, data:
// <a href={safeHref(e.link)} target="_blank" rel="noopener noreferrer">
// <img src={safeHref(b.backgroundImgLink)} alt="" />
```
Also add a `Content-Security-Policy` (no `unsafe-inline` for scripts, `frame-src` limited to Stripe, Whop, Coinbase, and so on, `object-src 'none'`, `base-uri 'none'`).

### S9: success page
```js
// Do not render success from the URL. Confirm with the server:
const { data } = useQuery(PURCHASE_STATUS, { variables: { purchaseId } });   // owner-scoped on the server
if (data?.purchaseStatus.state === 'paid') {
  gtag('event', 'conversion', { send_to: '…', value: data.purchaseStatus.usdValue, currency: 'USD' });
}
```

### S10: logout
```js
const logout = async () => {
  await fetch(`${API}/logout`, { method: 'POST', credentials: 'include', headers: { 'x-csrf': token } });
  apolloClient.clearStore();
  dispatch({ type: 'SET_USER', payload: false });
  navigate('/login', { replace: true });
};
```
Server: make `/logout` POST-only.

### S11: clear secrets
```js
case 'CLOSE_DIALOG':
  return { ...initial.dialog, dialogFormOpen: false, dialogTwoFactorKey: '', twoFactorCode: '',
           twoFactorTicket: '', twoFactorUserId: 0, captchaToken: '', captchaTicket: '' };
```
Clear the same fields after a successful add or update.

### S3 (HIGH — CORS subdomain reflection + CSRF + session theft)
**Fix CORS immediately.** The server reflects any `*.ro.place` subdomain origin back in `Access-Control-Allow-Origin` with `credentials: true`. Curl verified: `Origin: https://evil.ro.place` → reflected; `evil.com` / `evil.place` → not reflected. This must be an explicit allowlist (not a suffix/regex match):
```js
// Express middleware
const ALLOWED_ORIGINS = new Set(['https://ro.place', 'https://www.ro.place']);
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  // If origin is not allowed, do NOT set the header at all
  res.setHeader('Vary', 'Origin');
  next();
});
```
Additionally:
- Set `SameSite=Lax; HttpOnly; Secure` on the `RBXSESSION` cookie (`HttpOnly` blocks `document.cookie` theft via XSS; `SameSite=Lax` blocks cross-site subrequests).
- Reject GET for any money-moving resolver. Require a custom header (e.g. `apollo-require-preflight`) or a CSRF token on state-changing operations.
- Client: change `query` declarations for state-changing ops to `mutation` and use `useMutation`.

### S4 (server authorization)
- Server: ignore `customerId`, `userId` and `accountId` from the client for authorization. Resolve the user from the session, and check ownership of every `accountId`, `itemId` and `purchaseToken`. Recompute amounts and fees on the server. Rate-limit `canPurchase`, `fetchFundsSeller`, `createDeposit`.
- Specifically verify `initiateFundsPurchase`: the client sends `$amount`, `$customerId`, `$sellerId` — the server must validate the amount against allowed values and derive `customerId` from the session.

### S14: security headers
Add all of these as response headers on every endpoint:
```
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; frame-src https://checkout.stripe.com https://hooks.stripe.com https://js.stripe.com https://*.coinbase.com; connect-src 'self' https://api.ro.place; img-src 'self' data: https:; object-src 'none'; base-uri 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin
```

### S15: disable deprecated TLS
In your Cloudflare dashboard (or origin server config), set minimum TLS version to 1.2. Remove all CBC cipher suites if possible.

### S16: rate-limit alias batching
```js
// Apollo Server plugin or middleware
const MAX_ALIASES = 5;
const { visit } = require('graphql');
function checkAliasLimit(document) {
  let count = 0;
  visit(document, { Field() { if (++count > MAX_ALIASES) throw new Error('Too many fields'); } });
}
```

### S1 / S2: secrets
- Roblox: do not collect passwords and 2FA seeds. If cookie-based access is unavoidable, accept only the cookie, never return it to the browser, store it encrypted server-side, and tell sellers plainly what the cookie can do.
- Payments: accept restricted Stripe keys only (`rk_live_…`, minimal scopes), reject `sk_live_…`. Prefer OAuth (Stripe Connect, PayPal Commerce Platform) so sellers never paste secrets.

### B1: GlobalStyles
```js
<GlobalStyles styles={(theme) => ({
  html: { backgroundColor: `${theme.body} !important`, color: theme.mainTextColor },
  body: { backgroundColor: `${theme.body} !important`, color: theme.mainTextColor },
})} />
```

### B3 / B12: error handling
```js
const code = err?.graphQLErrors?.[0]?.extensions?.code;
toast.error(err?.message ?? 'Something went wrong');
if (code === 'DUPLICATE_TICKET') navigate('/roblox-toy-codes', { replace: true });
```

### B4: explorer
```js
const grouped = useMemo(() => groupItems(...), [...]);          // pure
const rows = grouped.items.map(item => <Row key={item.itemId} onClick={() => handleClick(item)} />);
// handleClick created with useCallback([itemId, navigate, ...]); no setState inside useMemo
```

### B6: storage
```js
const store = {
  get: (k) => { try { return localStorage.getItem(k); } catch { return mem.get(k) ?? null; } },
  set: (k, v) => { try { localStorage.setItem(k, v); } catch { mem.set(k, v); } },
  remove: (k) => { try { localStorage.removeItem(k); } catch { mem.delete(k); } },
};
const mem = new Map();
```
Use it everywhere, including the theme `useState` initialiser.

### B7: Intercom
```js
useEffect(() => {
  if (loading) return;                     // wait until the user query resolves
  if (user) update({ email: user.email, userHash: user.intercomHmac });
  else shutdown();                         // Intercom's own API, not document.cookie
}, [user, loading]);
```

### B8: route gate
```js
const { pathname } = useLocation();        // inside the Router, so it updates on navigation
const hasSeenApp = useSyncExternalStore(subscribeStorage, () => store.get('user_data'));
```

### B9 / B13: add `.catch` handlers
```js
maintenance({ fetchPolicy: 'no-cache' }).then(…).catch(() => setMaintenance(false));
currency({ fetchPolicy: 'no-cache' }).then(…).catch(() => {});
```

### B10: purchase function
- Remove `sponsorCode` only after the purchase reaches a terminal state (success or hard failure), not on the first response.
- Guard: `n.paymentIntent?.status`, `s.next_action?.type`.
- Use one shared constants map for method names, not string literals.

## Suggested order of work
1. **S3 CORS fix** (minutes of server work — replace subdomain regex/suffix match with explicit origin allowlist). Set `HttpOnly; SameSite=Lax; Secure` on `RBXSESSION` in the same deploy.
2. **S14 security headers** (Cloudflare page rules or Express middleware — an hour at most). Adds CSP, HSTS, X-Frame-Options.
3. **S15 TLS** (Cloudflare dashboard: set minimum TLS to 1.2 — one click).
4. **S4 server authz** (verify `initiateFundsPurchase` amount/identity handling).
5. S5, S6, S7, S8, S16 (client XSS hardening + alias batching limit).
6. S1 and S2 (product/design decisions around Roblox secrets and payment keys).
7. B6, B1, B3, B7 (visible Safari and UX breakage).
8. The rest.

## Verified test results (2 Dec 2026)

| Test | Method | Result |
|------|--------|--------|
| `document.cookie.includes('RBXSESSION')` | Safari Console | `true` — cookie is **not HttpOnly** |
| `GET /graphql?query={__typename}` | Browser | `{"data":{"__typename":"Query"}}` — **GET executes queries** |
| `GET /graphql?query={maintenanceInfo}` | Browser | `{"data":{"maintenanceInfo":false}}` — public data via GET |
| CORS `Origin: https://evil.ro.place` | curl | `access-control-allow-origin: https://evil.ro.place` — **subdomain reflected** |
| CORS `Origin: https://evil.com` | curl | No `access-control-allow-origin` — not reflected |
| CORS `Origin: https://evil.place` | curl | No `access-control-allow-origin` — not reflected |
| CORS `Origin: https://ro.place` | curl | `access-control-allow-origin: https://ro.place` — reflected |
| Cross-origin fetch from `claudeusercontent.com` | Browser PoC | **Blocked** — browser did not send credentials cross-site |
| `access-control-allow-credentials` | All requests | `true` on every response |
| Raffle `fetchUserRaffleInfo` with unknown user | Browser | `USERNAME_DOES_NOT_EXIST` — **enumeration oracle** |
| Nuclei scan | Kali | 34 findings: alias batching, field suggestions, missing headers, TLS 1.0/1.1, multiple GraphQL endpoints |
| SSL cert SAN | Nuclei | `*.ro.place`, `admin.earn.ro.place`, `ro.place` |

## Open verification items
- **SameSite attribute on RBXSESSION**: Browser PoC from `claudeusercontent.com` was blocked (cookie not sent cross-site), consistent with `SameSite=Lax` (browser default). Not yet directly confirmed via cookie inspector. The CORS subdomain reflection is exploitable from same-site origins regardless of SameSite.
- **`initiateFundsPurchase` server validation**: Does the server trust client-supplied `amount`, `customerId`, `sellerId`? Test with a controlled initiate-only probe (do not complete payment).
- **Subdomain takeover scan**: Check whether any `*.ro.place` DNS records point to unclaimed services (dangling CNAMEs). A takeover would give the attacker a trusted CORS origin.
