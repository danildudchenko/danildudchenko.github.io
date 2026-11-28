# Web Cache Deception: Technique Notes

> Trick the cache into storing a **victim's dynamic, private response** (e.g. their account page with an API key) under a URL that looks static, then fetch that cached copy yourself. Opposite of poisoning: here you steal, not inject. Caused by cache rules and origin/cache **path-normalization mismatches**.

---

## 1. Core idea
Caches often store responses for "static-looking" paths (`.css`, `.js`, `/static/...`). If the origin **ignores a suffix** but the cache **caches by suffix**, you can request the victim's private page with a static-looking suffix:
```
/my-account              → dynamic, private (not cached)
/my-account/foo.js       → origin still serves my-account, cache stores it as .js
```
Send the victim a link to `/my-account/foo.js`; when they load it (authenticated) the cache stores their private response; then you request the same URL and read it.

## 2. Techniques (map to labs)

- **Path mapping discrepancy**: origin maps `/my-account/x` to the `my-account` handler (ignores `/x`), cache treats the full path → append `/anything.js`.
- **Path delimiters**: origin uses a delimiter the cache doesn't (`;`, `%3f`, `%23`, `.`) → `/my-account;foo.js` or `/my-account%23foo.js` reaches `my-account` at origin but looks static to the cache.
- **Origin server normalization**: origin normalizes `/my-account%2f%2e%2e%2fstatic/style.css` differently → craft a path the cache sees as static but origin resolves to the account page.
- **Cache server normalization**: the **cache** decodes/normalizes the path, so an encoded static suffix survives to cache the dynamic response.
- **Exact-match / static-extension rules**: the cache caches specific extensions (`.js`,`.css`,`.jpg`) or exact static paths → pick a suffix matching its rule.

## 3. Method on the exam

1. Find the sensitive dynamic page (`/my-account` showing an API key).
2. Determine how origin vs cache handle extra path segments/delimiters/encoding (test `X-Cache` on your own requests).
3. Build the deceptive URL that: origin → serves the private page; cache → caches it as static.
4. Deliver the URL to the victim (exploit server). After they visit, request the same URL yourself → read their API key from the cached response.

## 4. Exam one-liners
```
/my-account/foo.js (origin ignores suffix)           → path mapping
/my-account;foo.js  /  %23foo.css                     → path delimiters
/my-account%2f%2e%2e%2fstatic/x.css                   → origin normalization
encoded static suffix survives to cache                → cache normalization
suffix matches cache's static-extension rule            → exact-match rule
deliver URL to victim → then fetch cached copy          → steal API key
```

## 5. Prevention
Cache only responses explicitly marked cacheable (`Cache-Control`); key on the full normalized URL consistently across cache and origin; never cache authenticated/dynamic responses; make origin and cache agree on path parsing/normalization.
