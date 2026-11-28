# Race Conditions: Technique Notes

> A limited window where the app's state is inconsistent lets concurrent requests each "win" a check that should only pass once (limit overrun), or observe/act on half-built state. Tool: Burp Repeater **"Send group in parallel"** → single-packet attack (HTTP/2) or last-byte sync (HTTP/1).

---

## 1. The single-packet attack (how to fire simultaneously)
Put the requests in a **tab group** in Repeater → "Send group in parallel". Burp uses the single-packet attack (HTTP/2) to land them within ~1ms, removing network jitter. Turbo Intruder's `engine.queue` + `sendAll`/`gate` does the same at scale.

## 2. Limit-overrun (the classic)
A check-then-use with a gap (apply coupon, redeem, withdraw, vote). Fire the same request **N times in parallel** so all pass the "already used?" check before any updates state:
```
20× POST /coupon  (same session) in one parallel group
```
Each applies the discount → price collapses.

## 3. Bypassing rate limits
Rate-limit counter increments after the check → send the first N login attempts **in parallel** before the counter catches up → brute within the allowance window.

## 4. Multi-endpoint race (two different requests)
State set by endpoint A is consumed by endpoint B before validation completes. Fire **A and B together**:
```
group: [ POST /cart (add expensive item) , POST /cart/checkout ]  parallel
```
→ checkout processes before the item's price/validation applies (e.g. add gift card + checkout).

## 5. Single-endpoint race
Two requests to the **same** endpoint collide on shared state — e.g. two email-change requests so the confirmation token maps to the wrong (privileged) email, granting a `@dontwannacry` account.

## 6. Time-sensitive / partial-construction

- **Time-sensitive**: a token is generated from a timestamp; send two reset requests in the **same second** → identical/predictable token.
- **Partial construction**: during object creation there's a moment the object exists without its security field set (e.g. user created before password set) → race a request that uses the half-built object (register + confirm using a blank/known value).

## 7. Exam one-liners
```
Repeater tab group → Send group in parallel          → fire simultaneously
N× same request parallel                              → limit overrun (coupon)
N parallel logins before counter ticks                → rate-limit bypass
[set-state req + use-state req] parallel               → multi-endpoint
two email-change requests collide                      → single-endpoint
two reset requests same second                         → time-sensitive token
register + confirm race on half-built user             → partial construction
```

## 8. Prevention
Make the critical section atomic (DB transaction / row lock / unique constraint); don't split check-and-act; idempotency keys; avoid using mutable shared state across requests.
