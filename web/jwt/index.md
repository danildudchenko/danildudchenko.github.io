# JWT Attacks: Technique Notes

> JSON Web Tokens (`header.payload.signature`, base64url). If the server doesn't verify the signature properly, forge a token with `sub`/`username` = `administrator` and reach `/admin`. Use the **JWT Editor** Burp extension (adds a tab + "Sign"/"Attack" buttons).

---

## 1. Recon
Decode header & payload (Burp Inspector / jwt.io *offline*). Note `alg`, `kid`, `jku`/`jwk`, and the identity claim (`sub`, `username`, `email`). Target claim → change to `administrator`.

## 2. Unverified signature
Server doesn't check the signature at all → just change the payload claim to `administrator`, leave/garble the signature → access `/admin`.

## 3. `alg: none`
Server accepts unsigned tokens → set header `"alg":"none"`, payload `administrator`, **remove the signature** (keep the trailing `.`). (JWT Editor: change alg, strip signature.)

## 4. Weak signing key (brute-force the secret)
HS256 with a weak secret → crack offline:
```
hashcat -a 0 -m 16500 <jwt> /path/jwt.secrets.list
```
Get the secret (e.g. `secret1`) → in JWT Editor add a **Symmetric key** with that secret (base64 it) → change payload → **Sign**.

## 5. JWK header injection (self-signed key embedded)
Server trusts a public key embedded in the token's `jwk` header. JWT Editor → generate a new RSA key → "Attack → Embedded JWK" → it adds your public key and signs with your private key → change payload → access.

## 6. JKU header injection (key from a URL)
Server fetches the key set from the `jku` URL. Host your public JWK Set on the exploit server, set `jku` to it, sign with your private key:
```
header: {"kid":"<your-kid>","alg":"RS256","jku":"https://EXPLOIT-SERVER/jwks.json"}
```

## 7. `kid` path traversal
`kid` selects the key file. Point it at a predictable file whose contents you know, e.g. `/dev/null` (empty) and sign with an empty/null key:
```
"kid":"../../../../../../dev/null"
```
then sign HS256 with a key that is base64 of a null byte (`AA==`) → server reads empty key, matches.

## 8. Algorithm confusion (RS256 → HS256)
Server uses RS256 (verifies with RSA public key) but you downgrade to HS256 so it verifies with the **public key as an HMAC secret**:

1. Obtain the public key (`/jwks.json`, `/.well-known/jwks.json`, or derive from two tokens).
2. JWT Editor: create an HMAC key = the PEM public key (base64).
3. Change header `alg` to `HS256`, change payload, sign with that key.

## 9. Exam one-liners
```
change claim to administrator, ignore sig            → unverified signature
alg:none + remove signature                          → alg none
hashcat -m 16500 → secret → sign                      → weak key
Attack → Embedded JWK                                 → jwk injection
jku → your exploit-server jwks.json                   → jku injection
kid: ../../../../dev/null + null key                   → kid path traversal
RS256→HS256, public key as HMAC secret                 → algorithm confusion
```

## 10. Prevention
Verify the signature with a trusted key; enforce an expected `alg` (allow-list, never `none`); don't trust `jwk`/`jku`/`kid` to point at attacker data; use strong secrets; set `exp`.

---

## References

- [RFC 7519: JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [PortSwigger Web Security Academy: JWT attacks](https://portswigger.net/web-security/jwt)
