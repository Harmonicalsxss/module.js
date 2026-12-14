# Audit: ro.place `main.339e40a9.js` (client bundle, from Safari.pdf)

Scope and limits
- Static review of a minified production bundle (about 4MB, about 1.4MB app code). Nothing was run or sent to the live site.
- Read in full: app entry/router, GraphQL operations (module 2350), purchase flow, login/forgot-password, seller-account (Roblox cookie) dialogs and reducer, all `message` listeners, all `window.open` / `location.href` / storage calls in app code.
- Not read line by line: remaining page components and all third-party libraries.
- Client code cannot prove server-side flaws. Items marked VERIFY-SERVER need a check on the API.
- Source maps are not available here, so fixes are written against the likely source. Apply them in the original repo, not the bundle.
- If this is not your site, send these to its owner privately instead of testing anything live.

## Security findings

| # | Severity | Finding |
|---|----------|---------|
| S1 | High (design) | Roblox account secrets sent to the server: username + password (`retrieveAccountCookie`), the `.ROBLOSECURITY` cookie (`addAccountCookie` / `updateAccountCookie`), and the Roblox 2FA setup key (`twoFactorKey`). The cookie is also returned to the browser in `accountData{cookie proxy}`. |
| S2 | High (design) | Sellers paste live payment secrets into the page: Stripe `sk_live_…` (`enableStripe`, `enableStripeCheckout`), PayPal client secret (`enablePaypal`), VersatilePay API key. |
| S3 | High, VERIFY-SERVER | State-changing and money-moving operations are declared as GraphQL `query`: `itemPurchase`, `initiateFundsPurchase`, `createDeposit`, `createItemCryptoPurchase`, `retrieveAccountCookie`, `completeLogin2FA`. The client uses `credentials:"include"` with no CSRF header. If the API accepts GET queries, they are CSRF-able. |
| S4 | High, VERIFY-SERVER | Client sends identity and price fields: `customerId`, `userId`, `amount`, `accountId`. The server must derive identity from the session and recompute prices and fees. Fee constants are also shipped in the bundle (`REACT_APP_SERVICE_FEE…`), so check the server never reads them from the request. |
| S5 | Medium | Server-supplied URLs are navigated to without checking scheme or host: `window.location.href = redirectUrl` (PayPal, Stripe Checkout, VersatilePay, Whop, Versatile), `window.open(redirectUrl)`, and `<iframe src={redirectUrl}>` for Stripe 3DS. A `javascript:` or attacker URL from a compromised API or MITM becomes XSS or phishing. |
| S6 | Medium | Stripe 3DS `message` listener (`ze`) never checks `event.origin` or `event.source`. It accepts any window's message that carries the right `paymentIntentId`, and it uses the message's `clientSecret`. Mitigated by server re-verification, but it should not rely on that. |
| S7 | Medium | Discord OAuth listener (`Lq`) reads `e.data.type` before checking origin, so a `null` payload throws. It has no `.catch`. |
| S8 | Medium | Admin-controlled banner and toast data (`link`, `secondLink`, `backgroundImgLink`) go straight into `href` and `img src`. A `javascript:` link in a banner is stored XSS if an admin account or the banner source is compromised. |
| S9 | Medium | `/item/success`, `/funds/success`, `/toy-codes` success UI is driven only by the URL (`?value=`, `?paymentMethod=`). Anyone can link a victim to a page that says "Purchase successful. A trade has been sent." The same `value` is sent to Google Ads as a conversion value (`gtag conversion`), so it is attacker-settable and pollutes conversion data. |
| S10 | Low-Med | Logout is `window.open("https://api.ro.place/logout")`, a GET in a popup. That is cross-site triggerable (forced logout) and can be popup-blocked. Local user state is not reset. |
| S11 | Low | `dialogTwoFactorKey` (the Roblox 2FA secret) is never cleared by `CLOSE_DIALOG`, so it stays in the reducer and can be re-sent with the next account added or updated. `twoFactorCode`/`ticket` are not cleared either. |
| S12 | Low | Forgot-password and login show the server's raw error message. If messages differ for unknown vs known users, that allows account enumeration (VERIFY-SERVER). |
| S13 | Info | Public-by-design identifiers are in the bundle (PayPal client ID, reCAPTCHA site keys, Sentry DSN, Evervault IDs, Castle `pk_`, Intercom app ID). Not leaks. Check the Sentry DSN has rate limits and allowed-domain rules. Route guards (`allowedAccountType`) are client-only, so the API must enforce them. |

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

### S3 / S4 (server and client)
- Server: reject GET for any operation containing a mutation or a money-moving resolver. Require a custom header (for example `apollo-require-preflight`) or a CSRF token. Set `SameSite=Lax` or `Strict` and `HttpOnly; Secure` on the session cookie. Use a strict CORS allow-list with credentials.
- Client: change those `query` declarations to `mutation` and use `useMutation`.
- Server: ignore `customerId`, `userId` and `accountId` from the client for authorization. Resolve the user from the session, and check ownership of every `accountId`, `itemId` and `purchaseToken`. Recompute amounts and fees on the server. Rate-limit `canPurchase`, `fetchFundsSeller`, `createDeposit`.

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
1. S3 and S4 on the server (CSRF, GET-queries, authz). These are the most likely to cause real loss.
2. S5, S6, S7, S8 (about an hour of client work plus a CSP).
3. S1 and S2 (product decisions).
4. B6, B1, B3, B7 (visible Safari and UX breakage).
5. The rest.

---

# Audit: simplicitygift.com (Shopify theme, "honeybloom-theme-v1" / Dawn 15.3.0 base)

Scope and limits
- Passive review of the live, publicly served storefront only: homepage markup, response headers, and the theme's JS assets fetched directly from `www.simplicitygift.com/cdn/shop/t/2/assets/*`. Nothing was run against the store, no login, no checkout, no cart mutation, no scanning.
- The theme is a child of Shopify's own Dawn reference theme. The stock Dawn/Shopify-platform files (`cart.js`, `cart-drawer.js`, `cart-notification.js`, `global.js`, `predictive-search.js`, `product-form.js`, `quick-add.js`, `details-disclosure.js`, `details-modal.js`, `localization-form.js`, `search-form.js`, `animations.js`, `constants.js`, `pubsub.js`, `quantity-popover.js`) were checked for whether they'd been modified, not re-audited line by line: that code is upstream Shopify/Dawn, already widely reviewed, and unmodified here.
- Two theme assets are merchant/developer-added, not part of stock Dawn, and use a distinct `pp-` class prefix: `cart-upsell.js` (a "You may also like" cart-drawer widget) and `free-shipping-bar.js`. Both were read in full.
- Platform-level controls (session cookie flags, CSP, HSTS, `X-Frame-Options`) are Shopify's, not the merchant's, and were only checked for presence.
- `cdn.shopify.com/storefront/standard-actions.js` and the other `cdn.shopify.com`/`shopifycloud` assets are Shopify-hosted platform code, out of scope.
- If this is not your site, send these to its owner privately instead of testing anything live.

## Security findings

| # | Severity | Finding |
|---|----------|---------|
| T1 | Medium | `cart-upsell.js` `render()` builds each "You may also like" card by concatenating `product.title` and `product.url` straight into an `innerHTML` string, with no HTML-escaping (only the `alt` attribute escapes `"`). Anyone who can set a product's title in Shopify admin — any staff account, any installed app with `write_products` scope, or, per the storefront's own "Product Vendor Application" form in the footer, a vendor whose submission becomes a live product — gets **stored XSS** against every shopper who opens the cart drawer while that product is recommended. `product.url` is also interpolated into an unescaped `href="..."`, so a `"` in a handle would break out of the attribute too (lower likelihood, since handles are normally slugified by Shopify, but nothing in this code enforces it). |
| T2 | Info | The shop's CSP (`block-all-mixed-content; frame-ancestors 'none'; upgrade-insecure-requests;`) sets no `script-src`, so it gives no defense-in-depth against T1 — fixing the escaping is the actual fix, not the CSP. |
| T3 | Low | Footer links to `http://www.funkybrims.com` and `http://www.funktified.com` use plain HTTP instead of HTTPS. |

## Bugs

| # | Where | Bug |
|---|-------|-----|
| B1 | Product card markup, sold-out state | When a variant is sold out, the price block renders the same price twice (`price__regular` and `price__sale` both show the identical amount) with an empty `<s>` tag in between — the "sale" block isn't excluded when there's no real compare-at price on a sold-out item. Cosmetic only. |

## Fixes

### T1: escape before building the HTML string
```js
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
// in render(), replace the string-concatenation with escaped values:
html += '<div class="pp-upsell__card">'
  + '<a href="' + escapeHtml(url) + '" class="pp-upsell__image-link">'
  +   '<img class="pp-upsell__img" src="' + escapeHtml(imageUrl) + '" alt="' + escapeHtml(product.title) + '" loading="lazy" width="80" height="80">'
  + '</a>'
  + '<div class="pp-upsell__info">'
  +   '<a href="' + escapeHtml(url) + '" class="pp-upsell__title">' + escapeHtml(product.title) + '</a>'
  +   '<span class="pp-upsell__price">$' + price + '</span>'
  +   '<button class="pp-upsell__add" data-variant-id="' + escapeHtml(String(variantId)) + '">Add to Cart</button>'
  + '</div></div>';
```
Better: build each card with DOM APIs instead of string concatenation, so there's nothing to forget to escape:
```js
function buildCard(product, imageUrl, price, variantId, url) {
  const card = document.createElement('div');
  card.className = 'pp-upsell__card';

  const imgLink = Object.assign(document.createElement('a'), { href: url, className: 'pp-upsell__image-link' });
  const img = Object.assign(document.createElement('img'), {
    className: 'pp-upsell__img', src: imageUrl, alt: product.title, loading: 'lazy', width: 80, height: 80,
  });
  imgLink.appendChild(img);

  const info = document.createElement('div');
  info.className = 'pp-upsell__info';
  const titleLink = Object.assign(document.createElement('a'), { href: url, className: 'pp-upsell__title' });
  titleLink.textContent = product.title;
  const priceSpan = document.createElement('span');
  priceSpan.className = 'pp-upsell__price';
  priceSpan.textContent = '$' + price;
  const btn = document.createElement('button');
  btn.className = 'pp-upsell__add';
  btn.dataset.variantId = variantId;
  btn.textContent = 'Add to Cart';
  info.append(titleLink, priceSpan, btn);

  card.append(imgLink, info);
  return card;
}
// render(): productsEl.replaceChildren(...products.map(p => buildCard(p, ...)));
```

### T3: footer links
Change both links to `https://`.

## Suggested order of work
1. T1 — the only real security bug here, and cheap to fix.
2. T3 — one-line change.
3. B1 — cosmetic.
