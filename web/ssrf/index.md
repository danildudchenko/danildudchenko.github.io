# Server-Side Request Forgery (SSRF): Lab Notes

## Lab 1 — Basic SSRF against the local server

Context: a "check stock" feature takes a `stockApi` parameter containing a full URL, which the server fetches server-side to query stock status. Since the request originates from the server itself, it can reach internal-only resources not exposed externally — classic SSRF.

Steps:

1. Probe for an internal admin interface: `stockApi=http://localhost/admin`
2. Response leaks the admin panel HTML, including the delete-user endpoint. Use it directly through the same SSRF: `stockApi=http://localhost/admin/delete?username=carlos`

Why it works: the server trusts that `stockApi` will always point to its own legitimate stock-checking backend, and makes the request on the attacker's behalf with no restriction on the target host. Since the request comes from the server's own network position, it can reach `localhost`-only services (like an admin panel that's deliberately not exposed to the public internet) that an external attacker could never hit directly — the server itself becomes the proxy into its own internal network.

---

## Lab 2 — Basic SSRF against another back-end system

Context: same `stockApi` SSRF, but this time the internal admin panel isn't on `localhost` — it's on a **separate back-end system** somewhere in the internal network (a private IP range), whose exact address isn't known ahead of time.

Steps:

1. Sweep the internal subnet with Burp Intruder to find the live host — payload position on the last IP octet:
   ```
   stockApi=http://192.168.0.§FUZZ§:8080/admin
   ```
   (numeric payload list, e.g. 1–255) — look for a response that returns the admin panel instead of a connection error/timeout.
2. Once the live host is found (`192.168.0.159`), reuse it directly for the delete action:
   ```
   stockApi=http://192.168.0.159:8080/admin/delete?username=carlos
   ```

Why it works: same core SSRF mechanism as Lab 1 — the server will fetch whatever URL it's given — but here the target isn't a fixed, guessable address, so Intruder is used to brute-force which internal IP actually hosts the admin interface, port `8080` given as a hint/known detail rather than needing to be fuzzed too. Confirms SSRF isn't limited to `localhost` — any host the vulnerable server can reach on its internal network is fair game once you can enumerate it.

---

## Lab 3 — SSRF with blacklist-based input filter

Context: filter blocks literal `127.0.0.1`/`localhost` and `/admin` as substrings.

Payload (URL-encoded): `stockApi=http%3A%2F%2F127.1/adMiN`
Decoded: `http://127.1/adMiN`

Bypass techniques stacked together:

- `127.1` — alternative IP representation of `127.0.0.1` (shorthand form; IPv4 parsers accept omitted trailing octets). Other equivalents: `2130706433` (decimal), `017700000001` (octal).
- `adMiN` — mixed-case variation, bypasses a case-sensitive string match on `/admin`.
- Whole value URL-encoded, further obfuscating it from a filter doing plain substring matching on the raw text.

Other techniques from the same defense-bypass list, for reference:

- Register a domain resolving to `127.0.0.1` (or use `spoofed.burpcollaborator.net`, pre-set-up for this).
- Host a redirect (your own URL that 3xx-redirects to the real target) — try different redirect status codes and switching protocol (`http:` → `https:`) during the redirect, since some filters only validate the *initial* URL, not where it ends up.

Why it works: a blacklist filter matching on literal substrings only catches the exact forms it was written to recognize — any equivalent representation of the same address/path that isn't byte-for-byte one of those literal strings sails through, even though it resolves/routes to the identical target once actually used.

---

## Lab 4 — SSRF with filter bypass via open redirection vulnerability

Context: `stockApi` can't be pointed directly at a different host (filtered/rejected). But a separate `/product/nextProduct?path=...` endpoint has an **open redirect** — whatever you put in its `path` parameter gets placed straight into the `Location` header of a redirect response. Chain the two: feed the open-redirect URL into `stockApi`; the server follows the redirect server-side, landing on whatever internal host `path` points to.

**Working payload** — relative path, no encoding needed:
```
stockApi=/product/nextProduct?path=http://192.168.0.12:8080/admin/delete?username=carlos
```

Debugging notes from getting here:

- Sending the **same payload as a full absolute URL** (`stockApi=https://<lab-host>/product/nextProduct?path=...`) got rejected with `"Invalid external stock check url 'Invalid URL'"`. Switching to a **bare relative path** (no scheme/host) fixed it immediately, with zero encoding changes.
- The double `?` in the payload (`?path=...?username=...`) is **not** actually a problem — a `?` after the first one is valid, ordinary text within a URL's query string per spec, not a parsing conflict. (Earlier suspicion that this needed encoding was wrong — encoding it made things worse, not better, since the form parser + app-level parser each decode the value once, so encoded characters just get progressively mangled through multiple decode passes instead of fixing anything.)
- Most likely explanation for absolute-vs-relative: `stockApi` probably goes through a host-validation check before being trusted. A relative path has no explicit host for that check to examine (implicitly resolves against the app's own origin, likely allowed/skipped), while an explicitly-specified absolute URL — even pointing at the same host — triggers a different, stricter validation path that rejects it. Not confirmed from source, but matches the observed behavior exactly.

Why it works overall: the app defends `stockApi` against direct host tampering, but never accounts for a *same-origin* endpoint that itself performs a redirect to anywhere the attacker likes. The SSRF filter only ever sees a same-origin, "safe-looking" URL — the actual malicious destination is hidden one hop away, resolved only when the server follows the redirect itself.

**General takeaway**: when chaining SSRF through a same-origin open redirect, prefer a bare relative path over a fully-qualified absolute URL — it's less likely to trip host-based validation, even when both would resolve to the identical destination.

---

## Blind SSRF via Referer header (out-of-band detection)

### Lab: Blind SSRF with out-of-band detection

Scenario: the site uses analytics software that fetches the URL specified in the Referer header when a product page is loaded. Goal: get the backend to make an HTTP request to a public Burp Collaborator server.

### What worked and what did not

Attempt 1, did not trigger a Collaborator hit:
```
GET / HTTP/2
Host: <lab-id>.web-security-academy.net
Referer: https://<collaborator-id>.oastify.com/
```

Attempt 2, triggered a Collaborator hit successfully:
```
GET /product?productId=3 HTTP/2
Host: <lab-id>.web-security-academy.net
Referer: https://<collaborator-id>.oastify.com/
```

### Why it worked on one and not the other

The vulnerable behavior is not global. It is wired into the backend code path for the product page specifically, not into every route on the site. The lab description says this explicitly: "fetches the URL specified in the Referer header when a **product page** is loaded." The homepage (`/`) simply does not run that analytics code at all, so changing the Referer header there has nothing to act on, there is no bug on that page, the feature that reads Referer does not exist there.

This is not really a "why did the same technique behave differently" question, it is a "did I send the payload to the right endpoint" question. The payload and header were correct the whole time. The mistake was testing the wrong page first.

### Right approach to identify the trigger point

On this lab, the task description told you exactly where to test ("when a product page is loaded"). Read PortSwigger lab descriptions literally, the wording is precise and usually names the exact page, action, or feature that contains the vulnerable code path (e.g. "when a product page is loaded", "when a report is generated", "when the support ticket is viewed by an agent"). Do not default to testing `/` or the most obvious page first, test whatever the description names.

On the exam (no lab description to lean on) or in a real blackbox engagement, use this process instead:

1. Map every distinct page/feature type first (product page, search, cart, checkout, contact form, admin views, generated reports, etc.) before touching Collaborator. Do not assume a header is processed the same way everywhere just because it worked once.
2. Test one page type at a time, and give yourself a way to know which specific request caused which specific interaction. Either:
   - Use a fresh, unique Collaborator payload per test (Burp Collaborator client can generate a new subdomain per click), or
   - Keep a written log of exactly which request you sent immediately before each "Poll now", since Collaborator interactions can arrive with a short delay and firing off several tests back to back makes it easy to misattribute a hit to the wrong request.
3. If a page's response is noticeably slower than a baseline request to the same page, that alone is a hint the backend may be making an outbound request server-side before responding, even before Collaborator confirms it. Worth noting as a secondary signal when the header/parameter under test is suspected of triggering a server-side fetch.
4. Do not conclude a technique "doesn't work" from a single negative result on one endpoint. A negative result only tells you that specific endpoint does not process that input that way, it tells you nothing about the rest of the application.

### Takeaway

A failed attempt on the homepage was not a failed attack, it was a correctly-executed attack against a page that never had the vulnerability to begin with. The core skill this lab is actually testing is reading comprehension of the scenario plus systematic endpoint coverage, not the Referer/Collaborator technique itself, that part was already right on the first try.
