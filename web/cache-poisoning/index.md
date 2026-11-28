# Web Cache Poisoning: Technique Notes

> Get a harmful response cached and served to other users. Find an **unkeyed** input (header/param the cache ignores when building the cache key) that still changes the response, inject a payload through it, then ensure your request is the one that gets cached. Usual win: cached XSS hitting the admin.

---

## 1. Workflow

1. **Identify unkeyed inputs** (Burp **Param Miner** → "Guess headers/cookies/params"). Common: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`, `X-Forwarded-For`, odd cookies, extra query params.
2. **Confirm it's cached**: look for `X-Cache: hit/miss`, `Age`, `Cache-Control`, and a consistent cache key (same URL).
3. **Make it harmful**: the unkeyed input is reflected into a sink (script `src`, redirect, etc.).
4. **Cache it**: send the malicious request repeatedly until `X-Cache: hit`; victims on that URL get it.

## 2. Classic vectors

- **Unkeyed header → XSS**: `X-Forwarded-Host: EXPLOIT-SERVER` reflected into a `<script src>` → host `/resources/js/tracking.js` returning `alert(document.cookie)`.
- **Unkeyed `X-Forwarded-Scheme`/`Host`**: cause a redirect to your host, or build an absolute resource URL.
- **Unkeyed cookie**: a cookie reflected into the page → poison for all users hitting the cached page.
- **Multiple headers**: need two (e.g. `X-Forwarded-Host` + `X-Forwarded-Scheme: nothttps`) together to trigger the reflect+redirect.

## 3. Cache-key manipulation

- **Unkeyed query string**: the cache keys only the path, ignoring the query → inject a param reflected into the response; poison the base URL.
- **Unkeyed param within the query**: cache keys the whole query but excludes one param (`utm_content`) → poison via it (cache parameter cloaking).
- **Fat GET**: cache keys the URL but the app reads a **body param** on a GET → smuggle the payload in the body.
- **Parameter cloaking**: duplicate param (`?param=legit&param=evil` / `;` delimiter) so cache and app parse differently.
- **Normalization**: cache normalizes the key differently than the origin (encoded chars, `/%2F`), letting you cache a payload under a normal-looking URL. Can combine with the key not including the payload char.

## 4. Chaining

- Cache poisoning + **unkeyed header** reflected unencoded → stored-style XSS to every visitor incl. admin.
- Cache poisoning to **DoS** (bad header → error response cached).
- With **request smuggling / H2 tunnelling** to control what's cached.

## 5. Exam one-liners
```
Param Miner → guess unkeyed headers                  → discover input
X-Forwarded-Host: EXPLOIT → cached <script src> XSS
X-Cache: hit / Age                                    → confirm caching
X-Forwarded-Scheme: nothttps (+ X-Forwarded-Host)     → multi-header redirect
unkeyed query param reflected                          → cache-key poisoning
utm_content cloaking / duplicate param                 → parameter cloaking
fat GET (payload in body)                              → fat GET
key normalization mismatch                             → normalization
```

## 6. Prevention
Don't take input from unkeyed headers; include all response-affecting inputs in the cache key (or `Vary`); cache only truly static content; strip hop-by-hop headers; avoid reflecting headers into responses.
