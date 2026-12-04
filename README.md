# lean-policy-demo

A Rust CLI that verifies evidence, then asks a **policy written in Lean** to decide. Two demos share it:

- **Swaps** (`swap run`, `swap gen`, `swap test`, `swap fetch`).
  1. A user's swap or order intent is signed with a passkey.
  2. A liquidity provider quotes it.
  3. Rust gathers and verifies the witnesses: the passkey assertion, a Sui checkpoint certified by a quorum of validators, BTC prices from Binance and Bybit with the TLS certificate chains that carried them, an RFC 3161 timestamp over the checkpoint and the prices, and an exclusion witness (a stub).
  4. Lean checks the quote against the intent, a JSON policy (slippage, price and amount bounds) and the witness facts. Theorems about the decision function are proved whenever the Lean code compiles.
  5. An approved swap is signed with Ed25519.
- **Governance** (`demo`, `sign`, `check`). Signed commands (Ed25519 or passkey) are checked by a Lean template and a JSON config, both chosen when the program starts.

**Rust verifies, Lean decides.** Lean never sees a signature, a certificate or a timestamp token. It sees the facts Rust established, such as "this checkpoint carries 6,762 of 10,000 units of voting power" or "this chain is valid for `api.binance.com` at 08:16:33". Lean reads its own policy and config files.

**The same Lean code runs in two ways:**

| `--mode` | What it is | Built |
|---|---|---|
| `process` | a Lean executable answering JSON lines on stdin/stdout | by Lake on your Mac, when first needed, cached |
| `dylib` | a shared library loaded into the CLI (`demo` and `swap` load it into a child copy of the CLI) | by Lake on your Mac, when first needed, cached |

The CLI binary is a Rust program, plus the C and assembly code of the `blst` and `ring` crates. It contains no Lean runtime and no GMP: Lean, which depends on GMP, comes from Lean's own toolchain on your Mac (see [What you need on your Mac](#what-you-need-on-your-mac)).

```
 swap intent (passkey)  ─┐   Rust                                    Lean (one codebase, two ways to run)
 RFQ quote              ─┤   ────────────────────────────────        ────────────────────────────────────
 Sui checkpoint (BLS)   ─┤   verify every piece of evidence   facts  Swap.Spec: twelve checks
 Binance / Bybit + TLS  ─┼─▶ reduce it to plain facts       ───────▶ Swap.judge: approve (with a proof) or
 RFC 3161 timestamp     ─┤   (refused evidence: flag = false) ◀───── reject (the failed checks)
 exclusion (stub)       ─┘   Rust reference model, Ed25519   verdict Swap.Theorems: proved at compile time
```

## What you need on your Mac

- **macOS 15 or later.** Lean's own programs declare macOS 11, but the GMP and libuv code in its toolchain (`lib/libgmp.a`, `lib/libuv.a` and the copies inside `libleanshared.dylib`) was compiled for macOS 15. Everything here was verified on macOS 27.2 on Apple silicon; older versions have not been tried.
- **Xcode Command Line Tools** (`xcode-select --install`). The system compiler `cc` links the CLI, compiles the C code of the `blst` and `ring` crates, and compiles the policy's C shim, `lean/c/policy_shim.c`.
- **Rust 1.88 or later**, from rustup.
- **elan**, Lean's toolchain manager: the installer script from [github.com/leanprover/elan](https://github.com/leanprover/elan), which installs elan alone, or `brew install elan-init`, whose Homebrew formula also installs Homebrew's `gmp`, `openssl@4` and `coreutils` packages (the elan binary links none of them, and this repository does not use them). Install nothing else for Lean: the first time the CLI needs Lean, it asks elan for the version pinned in `lean/lean-toolchain` (`leanprover/lean4:v4.36.0`). That is Lean's official release, about 640 MB to download and 3 GB on disk.
- **Network access**: once, for that download; and for live swaps, to `graphql.mainnet.sui.io`, `api.binance.com`, `api.bybit.com` and `timestamp.digicert.com`. The governance demo runs offline.
- **Where Binance or Bybit is blocked** (they refuse some regions with HTTP 451 or 403): with one of a policy's venues blocked, the report shows `no price (HTTP 451)` and the policy cannot approve; with every venue the policy uses blocked, `swap run` stops with exit code 2 and names each venue's status. The test sets still run offline on the witness recorded in this repository:
  ```sh
  W=crates/price-oracle/tests/fixtures/witness-2026-12-03.json
  target/release/lean-policy-demo swap gen --witness $W --out swap-tests/offline.json
  target/release/lean-policy-demo swap test swap-tests/offline.json --witness $W
  ```

**GMP is Lean's dependency, not this repository's.** This repository depends on Lean, and Lean's runtime uses the GNU Multiple Precision library (GMP) for large numbers. The repository contains no GMP in any form, and the CLI binary built from it contains none either. The GMP that Lean uses comes inside the Lean toolchain that elan installs from Lean's releases (`lib/libgmp.a`, and inside `libleanshared.dylib`, which dylib mode loads); Lake links it into `policy-host`, the process-mode executable it builds on your Mac. See [Licenses](#licenses).

## Quick start

```sh
brew install elan-init        # or, on macOS and Linux: curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y --default-toolchain none
cargo build --release         # Rust only: building the CLI needs no Lean
target/release/lean-policy-demo swap run      # a live swap: needs network access
target/release/lean-policy-demo demo          # the governance demo: offline
```

- **First run.**
  - If the pinned toolchain is missing, the CLI first installs it through elan.
  - Lake then builds each template the command needs into `.policy-cache/`. On an idle Apple Silicon laptop that took about 6–13 s for process mode and 4–6 s for dylib mode, a first `swap run` 18 s and a first `demo` 32 s (two templates, both modes). A busy machine takes longer; the samples below came from one (see [Two ways to run Lean](#two-ways-to-run-lean)).
- **Later runs** hit the cache: a `swap run` took 3 s, mostly fetching the live evidence. Both templates in both modes take about 240 MB. Delete them with `rm -rf .policy-cache`.
- **elan from the installer script** goes to `~/.elan/bin`, which only new terminals have on `PATH`; in the same terminal run `export PATH="$HOME/.elan/bin:$PATH"` first.
- **Without elan on `PATH`**, a command that has to build stops with exit code 2: `elan was not found on PATH; install it with brew install elan-init, …`. Once the cache is built, elan is no longer run; dylib mode still loads `libleanshared` from the toolchain elan installed.
- **Where it runs.** The CLI reads `lean/`, `templates/`, `configs/`, `policies/`, `keys/`, `requests/` and `demo/` from the current directory. `--root <dir>` points it at another copy.

## The swap demo

### What `swap run` does

1. **Fetch the witness**, in an order that matters:
   1. the latest Sui checkpoint, whose time is a lower bound for everything after it;
   2. the BTCUSDT ticker of each venue the policy names (Binance, Bybit), with the certificate chain and `Date` header of the TLS connection that carried it;
   3. an RFC 3161 timestamp from DigiCert over SHA-256 of all of the above, whose time is an upper bound.
2. **Verify it in Rust** (crate `crypto-witness`, details below). The witness then goes through JSON, and every fact is derived again from that copy's raw evidence alone; the answer must not change.
3. **Build and sign the intent.** The user's limit is placed relative to the market (`--user-slippage-bps`, default 100), or given as `--user-limit`. The intent text is signed with the user's passkey (a software authenticator producing real WebAuthn bytes).
4. **Quote it.** The quote's price is `--proposal-offset-bps` (default 10) against the user from the reference price: the lowest venue price for a buyer, the highest for a seller. `--proposal-price` gives a fixed price instead.
5. **Verify the passkey assertion and take the exclusion witness**, then send Lean the facts.
6. **Lean decides** in each requested mode (`--mode all` by default). An independent Rust implementation of the same twelve checks decides too. The CLI requires every mode and the Rust model to agree.
7. **Execute.** If the swap is approved, an Ed25519 key generated for this run signs a record binding the swap to SHA-256 hashes of the intent text, the passkey assertion, the policy file, the witness, the exact input Lean judged and Lean's verdict. The policy file is hashed before Lean reads it and again before signing; a difference refuses the signature (a change made and undone in between goes unseen). The assertion, witness, Lean input and verdict are hashed as JSON with sorted keys and no whitespace, the form `--json` prints, so the hashes can be recomputed from that output. The signature is then verified back. In production the key would live in a KMS or HSM.

Exit codes: 0 approved and signed, 1 rejected, 2 an error, or the modes, the Rust model or the re-verified evidence disagree; the message says which. Lean and the model must agree on every check, on the decision and on the list of failed checks. Arguments are checked before anything is fetched.

```
$ target/release/lean-policy-demo swap run --policy standard --side buy --amount 0.01 --proposal-offset-bps 10
1. Intent, signed with bob's passkey (WebAuthn ES256; challenge = SHA-256 of this text)
     scheme=lean-policy-demo.intent.v1
     intent_id=01a240b8-abd8-77e6-9361-1ea1c1e21264
     user=bob
     kind=swap
     market=BTC-USDT
     side=buy
     base_amount=0.01
     quote_limit=517.527636
     issued_at=1796382174
     expires_at=1796382474

2. Quote from lp-demo (RFQ quote q-1d2dc0279c22)
     buy 0.01 BTC for 512.9160036 USDT, price 51291.60036 · created 2026-12-04T11:02:54Z · valid until 2026-12-04T11:03:54Z
     priced from the reference 51240.36 (the lowest venue price for a buyer), policy standard

3. Witnesses, verified in Rust (Lean receives only the facts)
   ✔  passkey     bob · user verified: yes · keys/registry.json
   ✔  exclusion   not processed · stub: always "not processed"; production proves non-membership in a Merkle tree
   ✔  checkpoint  Sui #352252648 (epoch 1331) at 2026-12-04T11:02:50.367Z · 78 of 122 validators, power 6723 ≥ 6667 of 10000 (BLS12-381)
   ✔  binance     51240.36 at 2026-12-04T11:02:53Z · TLS api.binance.com → DigiCert Global Root G2 · valid to 2027-01-09T23:59:59Z
   ✔  bybit       51242 at 2026-12-04T11:02:53Z · TLS api.bybit.com → Amazon Root CA 1 · valid to 2027-02-24T23:59:59Z
   ✔  timestamp   2026-12-04T11:02:54Z · RFC 3161 by DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 → DigiCert Trusted Root G4 (pinned) · stamps SHA-256 842a09ecd6694b19…
   window: prices taken between 2026-12-04T11:02:50.367Z and 2026-12-04T11:02:54Z (4 s; the policy allows 30 s)
   re-verified from the raw evidence alone: ✔ same facts

4. Decision: Lean (policies/standard.json) in each mode, and the Rust reference model
   process   .policy-cache/role-limits-…-process/.lake/build/bin/policy-host · cache hit · started in 37 ms · decision 889 µs
   dylib     .policy-cache/role-limits-…-dylib/.lake/build/lib/libpolicy_plugin.dylib · cache hit · started in 53 ms · decision 555 µs

   check             process  dylib    reference
   signed            ✔        ✔        ✔
   …                 (all twelve checks)
   withinMarket      ✔        ✔        ✔
   decision          APPROVE  APPROVE  APPROVE

   proved about this judge when it compiled (lean/Swap/Theorems.lean):
     judge_approves_iff_valid, failed_eq_nil_iff_valid, approved_signed_by_user, …

5. Execution
   signed with Ed25519 by a key generated for this run (production keeps it in a KMS or HSM)
   public key  5caa14ff…
   message     {"scheme":"lean-policy-demo.execution.v1","intentId":"01a240b8-…","intentSha256":"527a…","passkeyAssertionSha256":"7e77…","quoteId":"q-1d2dc0279c22",…,"policySha256":"daa6…","witnessSha256":"4020…","leanInputSha256":"f393…","verdictSha256":"42ba…","decidedAt":1796382174,"leanModes":["process","dylib"]}
   signature   948b39bf…
   ✔ the signature verifies (strict Ed25519)
```

Ways to see a rejection, each failing exactly the named checks in every mode:

| Command | Fails |
|---|---|
| `swap run --proposal-offset-bps 500` | `userLimit`, `withinMarket` |
| `swap run --policy tight --proposal-offset-bps 30` | `withinMarket` (tight allows 10 bps) |
| `swap run --tamper text` | `signed` (the text was edited after signing: `challenge_mismatch`) |
| `swap run --tamper wrong-key` / `--tamper no-uv` / `--signer dave` | `signed` |
| `swap run --tamper processed` | `notProcessed` |
| `swap run --kind order --side sell --tif fok --proposal-amount 0.005` | `matchesIntent` (a fill-or-kill order offered half) |

Other options: `--kind swap|order`, `--side buy|sell`, `--amount`, `--tif gtc|ioc|fok|gtd`, `--proposal-side`, `--expires-in`, `--valid-for`, `--user`, `--mode process|dylib|all`, and `--json` (every input, witness, fact and result, and the outcome with its reason, as one JSON object; an error after the arguments are parsed is one too, with `"outcome":"error"`). `--user-limit` replaces `--user-slippage-bps`, and `--proposal-price` replaces `--proposal-offset-bps`; giving both of a pair is refused.

### The intent

The fields follow a typical order-book API: a market (`BTC-USDT`), a side, a base amount, and either a swap's total limit (the most to pay when buying, the least to receive when selling) or an order's limit price and time in force (GTC, IOC, FOK or GTD). The user signs this exact text: `key=value` lines in a fixed order.

```
scheme=lean-policy-demo.intent.v1
intent_id=01a240b8-abd8-77e6-9361-1ea1c1e21264
user=bob
kind=swap
market=BTC-USDT
side=buy
base_amount=0.01
quote_limit=517.527636
issued_at=1796382174
expires_at=1796382474
```

- **Lean parses the signed text itself** (`lean/Swap/Canonical.lean`) and renders it back. The `signed` check requires the rendering to equal the signed bytes, so the intent Lean reasons about is exactly what the passkey signed.
- **The passkey signs that text.** Its WebAuthn challenge is SHA-256 of the text. Rust checks the assertion against the user's key in `keys/registry.json` (bob holds a device-bound passkey, dave a synced one) and reports `verified`, the signer, and user verification.
- **Amounts and prices are decimal text with at most 10 fractional digits.** Both sides turn them into whole numbers of 10⁻¹⁰ units (fixed point with 10 fractional digits) and accept only one spelling, so `0.010` is refused. Times are whole Unix seconds below 2^64, digits only.
- An order has `limit_price` and `time_in_force` in place of `quote_limit`.

The quote has the fields of a typical RFQ quote: `quoteId`, `lp`, `user`, `side`, `baseAmount`, `quoteAmount`, `createdAtMicros`, `validUntilMicros`.

### The witnesses

| Witness | What Rust verifies (crate `crypto-witness`) | Facts Lean gets |
|---|---|---|
| Passkey | WebAuthn ES256 assertion against the registered key: client data, rpId hash, user presence, the pinned backup-eligible flag, the DER signature (same rules as the governance demo) | `verified`, `signer`, `userVerified` |
| Exclusion | **A stub: it always answers "not processed".** A real one proves that the intent id is absent from a Merkle tree (sparse or indexed) whose root commits to every processed intent | `notProcessed` |
| Sui checkpoint | The BCS summary decodes completely. The committee comes from the previous epoch's last summary (`next_epoch_committee`, sorted by key, total power 10,000). Signer indices are strictly increasing and in range; every key and the signature pass subgroup checks; the BLS12-381 min-sig aggregate signature verifies over `[2,0,0] ‖ summary ‖ epoch`; signed power ≥ 6,667 | `verified`, `timestampMs`, `signedPower` |
| Prices | Each response came over a TLS connection whose chain (captured from that same connection, session resumption off) verifies with webpki against the Mozilla roots, for the venue's host, **at the timestamp's time** (if the timestamp is refused, at the response's own `Date`, so that a broken chain is still named; `timeProven` fails then anyway). The body holds the expected symbol and a positive price, which is normalized. A body without length framing counts only if the server closed the connection cleanly | per venue: `host`, `tlsVerified`, `notBefore`/`notAfter` (the path's validity window), `date` (the `Date` header), `price` |
| Timestamp | RFC 3161 token from `timestamp.digicert.com`: the TSTInfo stamps SHA-256 of the checkpoint and venue evidence (`evidence.stamped`) as compact JSON with its keys in the order they are written (not sorted), and echoes the request's random nonce; the signed attributes carry the TSTInfo digest and an ESSCertIDv2 hash of the signing certificate; the RSA signature over them verifies; the signer's extended key usage is critical and timestamping only; the chain verifies at the stamped time to **DigiCert Trusted Root G4, pinned** by SHA-256 `552f7bdc…ac89988` (it is not in the Mozilla TLS roots) | `verified`, `genTime` |

A refused piece of evidence still produces facts: its flag is `false` and its numbers are 0, and a venue whose chain is refused reports no price and no date (already in the witness's own facts). Lean then rejects it through the specification instead of never being asked. The token is fetched over plain HTTP, the only way DigiCert serves it; it is signed, so the transport adds nothing.

### The policy

Lean reads `policies/<name>.json` itself and validates it: every field is required and no other key is allowed, numbers are below 2^64, the time limits are at least 1 s, the bounds are consistent, and the venues are known and not repeated. The Rust model applies the same checks. (One difference: Lean also reads exponent spellings such as `3e1` for 30, where Rust requires plain digits; both refuse `30.0`.)

| Policy | Slippage | Price band (USDT) | Amount (BTC) | Evidence window | Venues agree within | Clock skew | Intent lifetime | Venues |
|---|---|---|---|---|---|---|---|---|
| `tight` | 10 bps | 20,000–200,000 | 0.001–0.1 | 15 s | 20 bps | 60 s | 300 s | Binance, Bybit |
| `standard` | 50 bps | 10,000–500,000 | 0.0001–2 | 30 s | 50 bps | 120 s | 900 s | Binance, Bybit |
| `wide` | 200 bps | 1,000–1,000,000 | 0.0001–10 | 60 s | 100 bps | 300 s | 3600 s | Binance, Bybit |
| `retail` | 100 bps | 10,000–500,000 | 0.00001–0.05 | 30 s | 50 bps | 120 s | 900 s | Binance |
| `whale` | 25 bps | 10,000–500,000 | 1–100 | 20 s | 30 bps | 60 s | 600 s | Binance, Bybit |

The evidence window (`maxPriceAgeSecs`) bounds the time from the checkpoint to the timestamp. The fetch order puts the venue requests between the two; the specification checks each `Date` header only to within the clock skew of that window. A quote may be created up to the clock skew after the timestamp.

### The specification: twelve checks

`lean/Swap/Spec.lean` defines each check as a decidable proposition over the input, and `Valid x` as "every check holds". Prices and amounts are compared by cross-multiplying natural numbers, with no division and no subtraction. Times are compared in whole seconds (the checkpoint's milliseconds are rounded down, to match the timestamp's resolution), except a quote's, whose microseconds are compared with seconds × 10⁶. Below, `tsa` is the stamped time, `cp` the checkpoint's time in whole seconds, `q`/`b` the quote and base amounts, `p` a venue price, and `s` the policy's slippage in basis points.

| Check | Holds when |
|---|---|
| `signed` | the passkey assertion verified, with user verification, by the intent's user, and the intent renders to exactly the signed text |
| `notProcessed` | the exclusion witness says the intent was not processed |
| `timeProven` | the checkpoint and the timestamp verified; signed power ≥ 6,667; `cp ≤ tsa ≤ cp + maxPriceAgeSecs` |
| `intentLive` | `issuedAt ≤ tsa + skew`, `tsa ≤ expiresAt`, and `expiresAt − issuedAt` is between 0 and `maxIntentWindowSecs` |
| `proposalLive` | the quote was created after the intent was issued and no later than `tsa + skew`, has not expired by `tsa`, and does not outlive the intent |
| `matchesIntent` | market `BTC-USDT`; the quote's user and side are the intent's; amounts are positive; the quote is for at most the intent's amount, and for all of it when the intent is a swap or a fill-or-kill order |
| `userLimit` | buying, the total is at most `quote_limit` (swap) or the price at most `limit_price` (order); selling, at least |
| `amountBounds` | `minAmount ≤ b ≤ maxAmount` |
| `priceBounds` | `minPrice · b ≤ q · 10¹⁰ ≤ maxPrice · b` |
| `sourcesAuthentic` | every policy venue answered; every answer from a policy venue came from its expected host over a verified chain valid at `tsa`, with a positive price and a `Date` within `[cp − skew, tsa + skew]` |
| `sourcesAgree` | for every two policy-venue prices `a`, `b`: `a · 10⁴ ≤ b · (10⁴ + maxSourceDivergenceBps)` |
| `withinMarket` | for every policy-venue price `p`: buying, `q · 10¹⁰ · 10⁴ ≤ p · b · (10⁴ + s)`; selling, `p · b · 10⁴ ≤ q · 10¹⁰ · 10⁴ + p · b · s` |

### The decision and what is proved

```lean
inductive Decision (x : Input) where
  | approve (proof : Valid x)
  | reject (failed : List Check)

def judge (x : Input) : Decision x :=
  if h : Valid x then .approve h else .reject (failed x)
```

An approval carries a proof that every check holds, so `judge` cannot approve an input that fails one. `lean/Swap/Theorems.lean` proves sixteen theorems about this `judge`. They are checked every time Lake compiles the Lean code, in either mode. The file sets `warningAsError`, so a `sorry` fails the build. `#print axioms` lists only Lean's standard `propext`, `Classical.choice` and `Quot.sound`.

| Theorem | States |
|---|---|
| `judge_approves_iff_valid` | `judge` approves exactly the valid inputs |
| `failed_eq_nil_iff_valid` | the list of failed checks is empty exactly for valid inputs |
| `approved_signed_by_user` | an approved swap was signed, with user verification, by the user the intent names, over exactly the text it was read from |
| `approved_not_processed` | an approved intent had not been executed |
| `approved_prices_fresh` | the decision rests on a certified checkpoint and a verified timestamp at most `maxPriceAgeSecs` apart |
| `approved_quote_live` | the quote was created after the intent and no later than the stamped time plus the clock skew, had not expired by the stamped time, and does not outlive the intent |
| `approved_not_expired`, `expired_never_approved` | an intent that expired before the stamped time is never approved |
| `approved_matches_intent` | the quote is for the intent's user and side, for at most its amount, and for all of it when it must fill in full |
| `approved_within_user_limit`, `approved_amount_in_bounds`, `approved_price_in_band` | the user's limit and the policy's bounds hold |
| `approved_venues_authentic` | every policy venue answered over a chain verified for its expected host |
| `approved_within_market`, `approved_buy_price` | the price is within the slippage of every venue's price, spelled out for a buyer |
| `slippage_monotone` | raising the policy's slippage never turns an approval into a rejection |

The theorems cover `judge` over the decoded input. Decoding the JSON, parsing the policy file and Rust's reduction of evidence to facts are outside them. The Rust reference model (`src/swap/reference.rs`) is a second implementation of the twelve checks in checked 128-bit arithmetic: a cross-check, not a proof.

### Test sets

```sh
B=target/release/lean-policy-demo
$B swap gen --out swap-tests/latest.json        # cases placed around the live price
$B swap test swap-tests/latest.json             # run them against a fresh witness, in every mode
$B swap fetch --out swap-tests/witness.json     # save a witness ...
$B swap gen --witness swap-tests/witness.json --out swap-tests/offline.json
$B swap test swap-tests/offline.json --witness swap-tests/witness.json    # ... and test without the network
```

- **`swap gen`** writes 23 cases per policy (115 for the five policies): approvals for each side, a partial IOC fill and a GTC sell; quotes past the slippage; quotes past the user's own limit; amounts and prices outside the policy's bounds; an expired intent, a quote that outlives its intent, an over-long lifetime and an intent from the future; a signature by someone else, without user verification, by the wrong key, or over edited text; an already-processed intent; a partial fill of a fill-or-kill order; and a quote on the wrong side.
- **Each case is relative to the market at test time.** Prices are basis points from the reference price and times are offsets from the stamped time, so market moves between `gen` and `test` don't change outcomes. Lifetimes follow the policy's intent window. A case that cannot be placed under a policy is left out and listed: a quote whose price would not stay well inside the policy's band (within half of it, so that market moves cannot push it out), an over-slippage quote when the slippage is near 100%, times that would overflow, or amounts and prices that would overflow or round to nothing. A policy listed twice is refused. Each case's expected outcome (approve, or the exact set of failed checks) follows from how the case is built and is written into the file. Neither implementation computes it. Unknown keys in a case file are refused.
- **A saved witness (`--witness`) is verified again when it is read**: if its facts differ from what its evidence verifies to, `swap gen` and `swap test` refuse it before anything else.
- **`swap test` fetches one fresh witness** and re-derives every fact from its raw evidence, after a JSON round trip, as `swap run` does. It checks that the witness itself passes each policy's witness-only checks (fresh, authentic, venues in agreement), fetching once more if not. It signs and builds every case, runs them all through Lean in each mode and through the Rust model, and passes only when every mode, the model and the expectation agree on every case.

```
Test set swap-tests/latest.json against a fresh witness
   witness: binance 50387.95, bybit 50377.4 · stamped 2026-12-04T08:25:22Z · evidence re-verified from raw bytes: ✔
   process   .policy-cache/…/policy-host · median decision 116 µs
   dylib     .policy-cache/…/libpolicy_plugin.dylib · median decision 98 µs

   case                                expected                        process  dylib  reference  what the case does
   retail/approve-swap-buy             APPROVE                         ✔        ✔      ✔          quote half the slippage above the lowest venue price
   …
   standard/intent-expired             REJECT intentLive+proposalLive  ✔        ✔      ✔          issued 600 s before the decision, expired by then
   …
   115 of 115 cases as expected in every mode and in the reference model
   PASS
```

### What the witnesses do not prove

- **TLS shows who the server was, not what it said.** A certificate chain proves the identity of the server the operator connected to, but the response body is not signed by the exchange. Anyone can pair a real chain with an invented body. The price witness is therefore only as trustworthy as whoever fetched it. Proofs that a third party can check need TLS attestation (TLSNotary or zkTLS-style protocols) or an attested TEE.
- **The checkpoint bounds the bundle, not each request.** It shows the evidence was assembled after the checkpoint existed; the `Date` headers are a consistency check on when each response was served. Both rely on the honesty of the operator, as above.
- **The Sui committee is taken from the RPC.** It is read from the previous epoch's last summary as served by `graphql.mainnet.sui.io`, not verified back to a trusted committee through every epoch change, as a light client would.
- **The intent is not timestamped.** Its `issuedAt` is the signer's own clock; the timestamp covers only the checkpoint and the prices.
- **The timestamp authority is trusted** for its time and its key.
- **The exclusion witness is a stub**, and the executor key and the passkeys are demo keys.

## The governance demo

`demo` runs every case in **`demo/scenarios.json`** in each mode. That file holds all the inputs (request file, signers, decision time) and the expected outcome of each, so you can add a case or change an expectation without touching Rust. One decision looks like this:

```json
{
  "id": "R5", "request": "requests/transfer-9000.json", "signers": ["bob"], "checkAfterSecs": 60,
  "expected": {
    "role-limits": {"open": "allow", "small-team": "allow", "treasury-2of3": "allow", "frozen": "command_not_allowed", "humans-only": "over_limit"},
    "quorum": {"open": "quorum_not_met", "small-team": "allow", "treasury-2of3": "quorum_not_met", "frozen": "command_not_allowed", "humans-only": "over_limit"}
  }
}
```

The file also lists the templates and configs to run, and the verifier cases (an envelope, an optional edit after signing, and the expected `verified` or refusal code).

The output first lists every input file. It then shows each case with its expected outcome and the result from each mode (abridged):

```
Inputs
  scenarios + expected outcomes  demo/scenarios.json                 6 verifier checks, 14 requests × 5 configs × 2 templates
  signer public keys (Rust)      keys/registry.json                  alice: Ed25519 · bob: passkey, device-bound · carol: Ed25519 · dave: passkey, synced
  requests (signed here)         requests/transfer-100.json          {"command":{"amount":100,"asset":"TOKEN-A","kind":"transfer"}}
                                 ...
  configs (read by Lean)         configs/open.json · configs/small-team.json · configs/treasury-2of3.json · configs/frozen.json · configs/humans-only.json
  templates (built by Lake)      templates/role-limits.lean · templates/quorum.lean
  modes                          process: Lean executable built by Lake, one JSON line per request
                                 dylib: shared library built by Lake, loaded into a child copy of this CLI
  ...

1. Rust verifier (when it refuses an envelope, Lean is not asked)
  #   request            signers         what was done                                        expected                     result
  V1  transfer-100.json  alice           amount edited from 100 to 1000 after signing         REFUSED bad_signature        ✔ REFUSED bad_signature
  V2  transfer-100.json  bob             amount edited from 100 to 1000 after signing         REFUSED challenge_mismatch   ✔ REFUSED challenge_mismatch
  ...
  V6  transfer-100.json  alice,bob,dave  a valid envelope                                     VERIFIED                     ✔ VERIFIED

2. Lean policy templates/role-limits.lean, run in 2 modes (process, dylib)
  process  .policy-cache/role-limits-10b60bf48984c167-process/.lake/build/bin/policy-host           built in 37.0 s · started in 1168 ms · median decision 94 µs
  dylib    .policy-cache/role-limits-19003d09700f56fa-dylib/.lake/build/lib/libpolicy_plugin.dylib  built in 8.0 s · loaded in 295 ms · median decision 26 µs
  ...

3. Lean policy templates/quorum.lean, run in 2 modes (process, dylib)
  process  .policy-cache/quorum-0d3edc5b11363f21-process/.lake/build/bin/policy-host           built in 15.0 s · started in 861 ms · median decision 31 µs
  dylib    .policy-cache/quorum-7a7073e4330e769b-dylib/.lake/build/lib/libpolicy_plugin.dylib  built in 7.3 s · loaded in 193 ms · median decision 26 µs

  configs/treasury-2of3.json: Three treasurers; a transfer needs two of them, and all three above 5,000.
    #    request                    signers          checked  expected             process  dylib    Lean's reason
    R1   transfer-100.json          alice            +60 s    DENY quorum_not_met  ✔ DENY   ✔ DENY   weight 1, needs 2 (role treasurer)
    R4   transfer-4000.json         alice,bob        +60 s    ALLOW                ✔ ALLOW  ✔ ALLOW  weight 2, needs 2 (role treasurer)
    ...

Summary
  Rust verifier  6 of 6 as expected (5 refused, 1 verified)
  role-limits    process 70/70 · dylib 70/70 · 34 allowed, 36 denied
  quorum         process 70/70 · dylib 70/70 · 25 allowed, 45 denied
  PASS: every result matches demo/scenarios.json, and the modes agree
```

How to read it:
- **Outcomes.** `ALLOW` / `DENY <code>` are the Lean policy's verdicts. `REFUSED <code>` means the Rust verifier rejected the envelope, so Lean was not asked.
- **Marks.** `✔` means the result equals the expected outcome. A mismatch shows `✘` with the actual outcome, is listed in the summary, and makes `demo` exit 1.
- **Checked.** "checked" is when the policy decides, relative to the signing time (`issuedAt`).

`--template quorum` runs one template, `--mode process|dylib` runs one mode, and `--json` prints machine-readable lines.

### Try it

`sign` signs a request with the demo keys. The envelope stores the payload as the exact signed text. `check` verifies the envelope in Rust and then asks the policy.

```sh
cargo build --release && B=target/release/lean-policy-demo && mkdir -p target/try

# allowed: alice (Ed25519) and bob (passkey) both sign; under role-limits one treasurer is enough
$B sign requests/transfer-100.json --as alice --as bob -o target/try/both.json
$B check target/try/both.json --template role-limits --config small-team
```
```
target/try/both.json
  verified by Rust:
    alice    ed25519
    bob      passkey  user verified: yes, synced: no
  sent to Lean:
    {"approvals":[{"passkey":null,"scheme":"ed25519","signer":"alice"},{"passkey":{"backupEligible":false,...},"scheme":"passkey","signer":"bob"}],"now":...,"payload":{...}}
  role-limits + small-team (process): ALLOW allow (alice holds role treasurer)
```

```sh
# the same decision from the dylib, which check loads into the CLI itself
$B check target/try/both.json --template role-limits --config small-team --mode dylib

# denied: the quorum template needs two treasurers under treasury-2of3 (exit 1)
$B sign requests/transfer-100.json --as alice -o target/try/alice.json
$B check target/try/alice.json --template quorum --config treasury-2of3 --mode dylib
#   quorum + treasury-2of3 (dylib): DENY quorum_not_met (weight 1, needs 2 (role treasurer))

# refused before Lean: the amount is edited after signing (exit 2)
sed 's/\\"amount\\":100/\\"amount\\":1000/' target/try/both.json > target/try/edited.json
$B check target/try/edited.json --template role-limits --config small-team
#   refused by the Rust verifier: alice: bad_signature (Lean was not asked)

# Rust verifies the passkey assertion; Lean refuses it because user verification is missing
$B sign requests/transfer-100.json --as bob:nouv -o target/try/bob.json
$B check target/try/bob.json --template role-limits --config humans-only
#   role-limits + humans-only (process): DENY human_required (treasurer needs a passkey with user verification: bob (human_required))
```

**Change the Lean code without touching Rust.** Copy a template, edit it, and point `--template` at the copy:

```sh
sed 's/"missing_role"/"no_role_holder"/' templates/role-limits.lean > target/try/my-policy.lean
$B sign requests/pause.json --as alice -o target/try/pause.json
$B check target/try/pause.json --template target/try/my-policy.lean --config small-team
#   target/try/my-policy.lean (process): built in 18.7 s, .policy-cache/my-policy-016a8ac33f9cf72d-process
#   role-limits + small-team (process): DENY no_role_holder (no approver holds role operator)
```

The second run reports `cache hit`. Any change to the template or to `lean/` produces a new cache key and a fresh build; the CLI itself is never rebuilt.

`check` accepts several envelopes and answers them with one loaded policy. `--now <unix time>` overrides the clock, and `--json` prints one line per envelope.

### Templates and configs

A template is one Lean file. It defines `Policy.name`, `Policy.Config` (the fields it reads from the config), `Policy.validate` and `Policy.decide`. Both templates read the same config files: unknown JSON keys are ignored, and every field a template does read is required.

| Template | Reads | Decides |
|---|---|---|
| `role-limits` | `signers[].roles`, `commands[].role` | Allow if one counted approver holds the command's role. Otherwise `missing_role`, or `human_required` / `synced_passkey` when the role holders were set aside. |
| `quorum` | the above plus `signers[].weight`, `commands[].threshold`, `assets[].escalateAbove`, `assets[].escalatedThreshold` | Sum the weights of distinct counted approvers who hold the role. A transfer above `escalateAbove` needs `escalatedThreshold`, anything else needs `threshold`; otherwise `quorum_not_met`. |

Before any template runs, the fixed host (`lean/PolicyHost.lean`, `lean/PolicyApi.lean`) applies checks the template cannot skip, in this order:
1. the payload decodes, and holds no keys beyond `command` and `issuedAt`, and `kind`, `asset` and `amount` in the command: every key is signed, so one the host does not read is refused, not ignored (`malformed_payload`);
2. `now ≤ issuedAt + maxAgeSecs` (`stale`) and `issuedAt ≤ now + maxFutureSecs` (`from_future`);
3. the command kind is listed (`command_not_allowed`);
4. a transfer has an asset and an amount (`malformed_command`);
5. the asset is listed (`unknown_asset`);
6. the amount is within `maxAmount` (`over_limit`).

The host then sets aside approvals it won't count:
- `not_in_config`: the signer isn't listed;
- `human_required`: the command is `humanOnly` and the approval isn't a passkey with user verification;
- `synced_passkey`: `allowSyncedPasskeys` is false and the passkey's backup-eligible flag is set.

| Config | Idea |
|---|---|
| `open` | Every listed signer holds every role, with high limits. Quorum asks for a second approver above 5,000. |
| `small-team` | Two treasurers (bob's approval weighs 2), one operator, two admins (bob, dave). Resume needs weight 2 from humans. |
| `treasury-2of3` | Transfers need 2 of 3 treasurers, and all 3 above 5,000; the maximum is 20,000. |
| `frozen` | Only pause and resume. Resume needs weight 2 from human admins, and synced passkeys don't count. With the demo signers only bob qualifies, so quorum never resumes, while role-limits (which ignores weights) lets bob resume alone. |
| `humans-only` | Every command needs a passkey with user verification, and synced passkeys are refused. The maximum is 5,000, but above 1,000 a transfer needs two such treasurers. Only bob qualifies, so quorum stops at 1,000. |

The signers are:
- alice and carol: Ed25519 keys;
- bob: a device-bound passkey;
- dave: a synced passkey.

All 140 verdicts (role-limits / quorum). Bold cells are where the two templates disagree:

| # | request [signers] | open | small-team | treasury-2of3 | frozen | humans-only |
|---|---|---|---|---|---|---|
| R1 | transfer 100 A [alice] | ✓/✓ | ✓/✓ | **✓/q** | cna/cna | **h/q** |
| R2 | transfer 100 A [bob] | ✓/✓ | ✓/✓ | **✓/q** | cna/cna | ✓/✓ |
| R3 | transfer 100 A [bob, no UV] | ✓/✓ | ✓/✓ | **✓/q** | cna/cna | **h/q** |
| R4 | transfer 4,000 A [alice,bob] | ✓/✓ | ✓/✓ | ✓/✓ | cna/cna | **✓/q** |
| R5 | transfer 9,000 A [bob] | **✓/q** | ✓/✓ | **✓/q** | cna/cna | ol/ol |
| R6 | transfer 9,000 A [alice,bob,carol] | ✓/✓ | ✓/✓ | ✓/✓ | cna/cna | ol/ol |
| R7 | transfer 50,000 A [alice,bob,carol] | ✓/✓ | ol/ol | ol/ol | cna/cna | ol/ol |
| R8 | transfer 100 B [alice,bob] | ua/ua | ua/ua | ua/ua | cna/cna | ua/ua |
| R9 | pause [carol] | ✓/✓ | ✓/✓ | ✓/✓ | ✓/✓ | **h/q** |
| R10 | pause [alice] | ✓/✓ | **mr/q** | **mr/q** | **mr/q** | **mr/q** |
| R11 | resume [dave] | ✓/✓ | **✓/q** | **✓/q** | **sy/q** | **sy/q** |
| R12 | resume [bob,dave] | ✓/✓ | ✓/✓ | ✓/✓ | **✓/q** | ✓/✓ |
| R13 | transfer 100 A [bob], 2 h later | st/st | st/st | st/st | st/st | st/st |
| R14 | transfer 100 A [bob], 1 h early | ff/ff | ff/ff | ff/ff | ff/ff | ff/ff |

These are the expected outcomes in `demo/scenarios.json`. `demo` checks each one in every mode, and `cargo test --test end_to_end -- --ignored --test-threads=1` also checks them against an independent copy of this table.

## Two ways to run Lean

Both run the same Lean function, `PolicyHost.handle : String → IO String`, which serves the governance operations (`load`, `decide`) and the swap operation (`swap`):
- `lean/Main.lean` calls it once per stdin line (process mode);
- `lean/c/policy_shim.c` exports it as four plain C functions, `policy_shim_abi`, `policy_shim_init`, `policy_shim_call` and `policy_shim_free` (dylib mode).

The shim exists because most of `lean.h` is `static inline` and so can't be called through FFI. Rust never touches a Lean object.

**Both are built by Lake on your Mac, the first time the CLI needs them.**
1. **Hash.** The CLI hashes the template, the fourteen files of the fixed project in `lean/` (listed in `src/engine/lean_sources.rs`; a new file there must be added to that list) and the mode.
2. **Build on a cache miss.**
   - It copies those files and the template (as `Policy.lean`) into a fresh directory.
   - It runs `lake +<pinned toolchain> build policy-host` (process) or `… build PolicyPlugin:shared` (dylib), with a deadline. The explicit toolchain means `ELAN_TOOLCHAIN` cannot swap the Lean version behind the cache key.
   - It moves the result into `.policy-cache/<template>-<hash>-<mode>/`. Concurrent runs each build in their own directory, and an entry that lost its artifact is rebuilt and replaced.
   - Lean errors are reported against your file and line. A template that uses `sorry` is refused.
   - Ctrl-C or SIGTERM stops Lake's whole process group and the policy child along with the CLI. A child copy of the CLI gets SIGTERM, so that it stops its own Lake build first. The next build removes any temporary directory an interrupted run left behind.
3. **Start.** In process mode it starts the executable; in dylib mode it loads the library on a dedicated thread.
4. **Ask.** Governance sends `{"id":1,"op":"load","path":…}`, after which Lean reads and validates the config, then `{"id":N,"op":"decide","facts":…}` per envelope. A swap sends `{"id":N,"op":"swap","policy":…,"input":…}`. Every reply echoes its id, and anything unexpected counts as a deny. In process mode a reply with the wrong id or shape also restarts the child, so output that template code writes to stdout can never pass for the next answer.

| | `--mode process` | `--mode dylib` |
|---|---|---|
| Artifact | `policy-host`, a static executable of about 105 MB (it contains the whole Lean library, see below) | `libpolicy_plugin.dylib`, about 0.5 MB, plus the toolchain's `libleanshared` (183 MB), found through an rpath |
| Build | about 5–40 s per template, at first use | about 3–8 s per template, at first use |
| Start | about 20 ms to 1 s: slow when the 100+ MB binary isn't in the OS file cache yet | about 0.05–0.3 s, more when `libleanshared` isn't in the OS file cache yet |
| One decision (median) | about 15 µs to 1 ms over a pipe | about 15 µs to 1 ms through a thread hop |
| Change the Lean code | edit and rerun: a new cache entry is built | edit and rerun: a new cache entry is built |
| Policy hangs | killed at the deadline (`--call-timeout-ms`, default 2000) → `timeout`; the next call respawns it | `timeout`, then every later call → `runner_dead`: the stuck thread can't be stopped from outside |
| Policy panics | the child aborts (`LEAN_ABORT_ON_PANIC=1`) → `policy_crashed`; the next call respawns | the process that loaded the library exits with code 1 (the shim calls `lean_set_exit_on_panic`) |
| Policy writes to stdout | the stray line fails the id check → `bad_reply`, and the child is restarted | no effect on verdicts: replies come back through the shim |
| Policy calls `exit` | → `policy_crashed`; the next call respawns | the process that loaded the library exits with code 1: an `atexit` guard turns any exit during a call into a deny (`IO.Process.forceExit` skips it) |
| Isolation | separate process with a cleared environment (only `LEAN_ABORT_ON_PANIC=1` and `LEAN_BACKTRACE=0`) | shares memory, signals and the process with whoever loaded it |

Measured on an Apple Silicon laptop, idle (a busy machine takes longer, builds included): governance decisions take 15–100 µs; a swap decision parses and checks more, about 0.1–1 ms. Start time is mostly `lean_initialize()`: `Lean.Data.Json` lives in the `Lean` package, so importing it initializes the whole Lean library, and `policy-host` links all of it statically.

Details worth knowing:
- **Panics are fatal on purpose**, including panics in top-level constants while the module initializes. In compiled Lean, `panic!`, `xs[i]!` and `get!` print a message and return the type's default value. A `Nat` of 0 or a `Bool` of false can turn a check into an allow.
  - `tests/fixtures/templates/faulty.lean` shows this. With Lean's default behavior, its `panic` command indexes past the end of an array, gets 0 back, and the verdict is `"allow":true`.
  - With fatal panics, as set up here, every mode denies it.
- **Dylib calls run on one dedicated thread.** That thread has a 1 GiB stack, like the Lean executable's main thread, and it also ran the Lean initializers.
- **`demo` and `swap` run dylib mode in a child copy of the CLI.** Each process then holds one Lean runtime, initializers never run after `lean_io_mark_end_initialization`, and a hung or crashing policy can't take the caller down. A child that has printed its results exits at once, so a call that timed out shows up as `timeout` and `runner_dead` results instead of a failed run. If the child may have to install the toolchain, the CLI does that first. `check --mode dylib` loads its one library into the CLI process itself.
- **The dylib needs the toolchain's libraries at run time.**
  - A Lake shared library leaves the Lean runtime unresolved and records no rpath.
  - `lean/lakefile.lean` therefore links `libleanshared` and records an rpath to `$(lean --print-libdir)`. On macOS it also drops the unused `libLake_shared` dependency and sets the install name to `@rpath/libpolicy_plugin.dylib`.
  - Shipping the dylib elsewhere means shipping `libleanshared.dylib` too and pointing the rpath at it, for example with `install_name_tool -add_rpath`.
  - Moving or reinstalling the toolchain breaks cached dylibs, because the rpath is absolute; `rm -rf .policy-cache` rebuilds them.
- **Linux is untested here.** The code paths for process and dylib mode exist but have not been run. The Lean runtime uses initial-exec TLS, so `dlopen` from a non-Lean host may fail with `cannot allocate memory in static TLS block`. Preloading the runtime avoids it, for example `LD_PRELOAD="$(lean --print-libdir)/libleanshared.so"`.

## Signatures: what Rust checks, what Lean decides

| Rust checks (any failure rejects the whole envelope, exit 2) | Lean decides (from the facts) |
|---|---|
| The payload is canonical JSON (sorted keys, no whitespace, no duplicate keys) and every number in it is a whole number from 0 to 2^64−1, so both sides read the same values | Freshness: `issuedAt` against `now`, with `maxAgeSecs` and `maxFutureSecs` |
| Every signer is in `keys/registry.json`; no signer appears twice; each registry key is unique; a passkey's BE flag matches the `backupEligible` recorded for it | Which command kinds are allowed, and per-asset limits |
| Ed25519: canonical 32-byte key in the prime-order subgroup; canonical R; s < L; `verify_strict` over the payload bytes | Roles, weights, thresholds and escalation |
| Passkey: 91-byte P-256 SPKI; `clientDataJSON` is an object of at most 2048 bytes and depth 16 (a leading byte order mark is dropped, as the spec's UTF-8 decode does), with type `webauthn.get`, challenge = base64url(SHA-256(payload)), the exact origin, and no cross-origin | Whether a passkey needs **user verification** (UV) |
| Passkey: `authenticatorData` of 37–1024 bytes with the right rpIdHash, user present (UP), no attested data, extension bytes only with the ED flag (not parsed: no extensions are requested), BS only with BE; DER signature over authData ‖ SHA-256(clientDataJSON) | Whether **synced** passkeys (BE set) count |

Many verifiers require UV unconditionally. Here, UV and the backup flags are passed to Lean as facts, so the policy decides whether they matter. (The swap specification requires UV.)

BE (backup eligible) belongs to the credential and never changes after registration. So the registry records it, and Rust refuses an assertion whose BE differs (`backup_eligibility_mismatch`). Otherwise a synced key used outside its authenticator could claim to be device-bound. BS (currently backed up) may change and is passed through as reported.

The demo keys are SHA-256 of public labels. They protect nothing and are not written to disk. Passkey assertions come from a software authenticator that produces the real WebAuthn byte format. bob's is device-bound (UP|UV), dave's is synced (UP|UV|BE|BS), and `--as bob:nouv` drops UV. Assertions from a real browser use the same format and the same checks, but none was captured for this demo.

An envelope looks like this:

```json
{
  "payload": "{\"command\":{\"amount\":100,\"asset\":\"TOKEN-A\",\"kind\":\"transfer\"},\"issuedAt\":1767225600}",
  "signatures": [
    { "signer": "alice", "ed25519": "<128 hex chars>" },
    { "signer": "bob", "passkey": { "authenticatorData": "<b64url>", "clientDataJSON": "<b64url>", "signature": "<b64url DER>" } }
  ]
}
```

## Writing your own template or config

- Start from `templates/role-limits.lean`. Keep `namespace Policy` and the four names `name`, `Config`, `validate` and `decide`.
- Import only core Lean (`PolicyApi` brings `Lean.Data.Json`). The build has no Lake dependencies and needs no network after the toolchain is installed.
- Use `open Lean (FromJson)` rather than `open Lean`: `Lean.Command` collides with `PolicyApi.Command`.
- Every field you read is required, and unknown keys are ignored. A typo in a key name therefore fails the load instead of silently dropping a rule. `tests/fixtures/configs/` shows the refusals.
- Avoid `!` accessors and `panic!`. They are fatal here, which denies the request: in process mode they also restart the child, and in dylib mode they end the process that loaded the library.
- Don't write to stdout or call `IO.Process.exit` from template code. Both are treated as failures (see the run-modes table).
- Compare times with additions (`now > issuedAt + maxAge`), not subtraction: `Nat` subtraction stops at 0.
- `sorry` is refused at build time, because reaching it would stop the process.
- To change the swap specification, edit `lean/Swap/Spec.lean` and keep `lean/Swap/Theorems.lean` proving; `src/swap/reference.rs` must change the same way, or `swap test` and the boundary test report the disagreement.

## Reason codes and exit codes

| Code | From | Meaning |
|---|---|---|
| `allow` | template | allowed |
| `stale`, `from_future` | host | outside the freshness window |
| `command_not_allowed`, `malformed_command`, `unknown_asset`, `over_limit`, `malformed_payload` | host | the command fails the config's basic rules (`malformed_command` also covers an asset or amount on a command other than transfer) |
| `missing_role`, `human_required`, `synced_passkey` | role-limits | no counted approver holds the role |
| `quorum_not_met` | quorum | not enough weight |
| `timeout`, `policy_crashed`, `runner_dead`, `runner_error`, `policy_error`, `bad_reply` | Rust runner | the policy did not answer properly; always a deny |
| `bad_signature`, `challenge_mismatch`, `backup_eligibility_mismatch`, `unknown_signer`, `duplicate_signer`, `payload_not_canonical`, `payload_not_integer`, … | Rust verifier | the envelope was rejected and Lean was not asked |
| `sui_*`, `tsa_*`, `tls_*`, `evidence_encoding` | `crypto-witness`, `price-oracle` | a piece of swap evidence was refused; its facts reach Lean as unverified |

| Exit | `check` | `demo`, `swap test` | `swap run` |
|---|---|---|---|
| 0 | every envelope was allowed | every result as expected, all modes agree | approved and signed |
| 1 | at least one was denied: by the policy, a timeout or a crash (in dylib mode, a panic or exit inside Lean also ends the run with 1) | a difference | rejected |
| 2 | invalid input: a verifier refusal, an unknown template or config, a build failure, or a config the policy rejects | an error | an error, or the modes, the Rust model or the re-verified evidence disagree |

## Layout

```
lean/                       fixed Lake project, copied into every build
  lean-toolchain            leanprover/lean4:v4.36.0
  lakefile.lean             lean_lib PolicyPlugin (shared library + shim), lean_exe policy-host
  PolicyApi.lean            governance: facts, verdicts, common config and the host-side checks
  PolicyHost.lean           load / decide / swap protocol; @[export policy_handle]
  Main.lean                 JSON-lines loop for process mode
  Swap.lean                 imports every Swap module, so every build checks the theorems
  Swap/                     Decimal, Types, Canonical (the intent text), Spec (twelve checks),
                            Decide (judge), Theorems, Host (JSON glue)
  c/policy_shim.c           C entry points for dylib mode
templates/                  role-limits.lean, quorum.lean
configs/                    open, small-team, treasury-2of3, frozen, humans-only (.json)
policies/                   tight, standard, wide, retail, whale (.json): swap policies
keys/registry.json          public keys of the demo signers
requests/                   the requests the governance demo signs
demo/scenarios.json         every governance input and its expected outcome
crates/crypto-witness/      passkey, Ed25519, TLS chains, RFC 3161 tokens, Sui checkpoints, decimals,
                            exclusion stub; certs/ holds the pinned DigiCert root
crates/price-oracle/        the HTTP client, Sui GraphQL, the venues, the witness and its verification;
                            tests/fixtures holds a witness recorded on 2026-12-03
src/main.rs, cli.rs         entry point; every command and option
src/envelope.rs, keys.rs    signed request files; the demo signers (keys from public labels)
src/output.rs               output that never panics; control characters other than line breaks
                            and tabs are printed as \uXXXX
src/verify/                 the governance envelope verifier (on crypto-witness)
src/engine/                 build cache (compile.rs, lean_sources.rs), process and dylib runners, the
                            child copy for dylib mode (selfcall.rs), child-process cleanup
src/demo/                   the governance demo (scenarios.rs, report.rs)
src/swap/                   the swap demo: model, params, flow, reference model, executor, cases, report
tests/end_to_end.rs         governance through the CLI; tests/fixtures holds faulty, broken and
                            init-panic templates, faulty.lean's config, and configs the loader refuses
tests/swap_end_to_end.rs    swaps through the CLI, offline and live
scripts/third-party-notices.py   writes THIRD-PARTY-NOTICES.md from Cargo.lock
THIRD-PARTY-NOTICES.md      the license texts of every crate compiled into the CLI binary
clippy.toml                 forbids std::thread::spawn, which panics when a thread cannot start
```

## Tests

```sh
cargo test --workspace                                   # 63 tests, no network or Lean: verifiers, BCS, BLS, TSA, the recorded witness, the reference model
elan toolchain install "$(cat lean/lean-toolchain)"      # first, so that no test spends its deadline on the download
cargo test --workspace -- --ignored --test-threads=1     # 18 ignored tests: 17 need the Lean toolchain, 4 the network
```

- **Without the network or Lean at run time:**
  - the passkey, Ed25519, TLS, timestamp and Sui verifiers. Sui uses BLS keys generated in the test for quorum, signer order, epoch and message layout;
  - the recorded witness, verified offline at its recorded times, plus thirteen edits to it, each refused with the expected codes; a refused chain leaves no price and no date;
  - a saved witness whose facts were edited is refused by `swap gen` and `swap test`;
  - the HTTP framing, the intent text, control characters kept out of the terminal, and JSON output that stays exact;
  - the reference model: every generated case expects what the model computes, also for extreme policies (with pinned case counts); each check at its exact boundary and one unit past it, for buy and sell swaps and orders;
  - the reason `swap run` gives for each outcome, and that the execution hashes can be recomputed from the printed JSON.
- **With the toolchain, governance:**
  - the full matrix in every mode, and sign/check round trips;
  - signed keys the host does not read, refused as `malformed_payload`, and a signed value that tries to add a line to the output;
  - freshness bounds;
  - hangs, panics (also while the module initializes), stray output and `exit` inside Lean;
  - edited and broken templates, and bad configs;
  - a fresh copy of the repository run with `--root`: built once, then a cache hit.
- **With the toolchain, swaps:**
  - Lean against the Rust model at every check's boundary and on refused evidence, in both modes;
  - the recorded witness's 115 cases in both modes against the model (offline);
  - a live approval whose signature and hashes the test checks itself;
  - live rejections;
  - live `gen` then `test`.
- **With the network only:** edits to freshly fetched evidence, each refused by the re-verifier.

Every run of the CLI in these tests has a deadline, and scratch directories are removed when a test passes (kept for inspection when it fails).

## Limitations

- The demo keys come from public labels, the executor key exists only for one run, and the exclusion witness is a stub.
- The swap witnesses prove less than they may seem to; see [What the witnesses do not prove](#what-the-witnesses-do-not-prove).
- There is no replay protection in the governance demo, and passkey sign counters are not tracked. Both need state kept between requests.
- Other WebAuthn steps left out:
  - the credential ID / `allowCredentials` match: the signer name plus the pinned public key stand in for it;
  - the `userHandle`;
  - parsing extension outputs.
- In dylib mode, Lean code can still end the process through `IO.Process.forceExit` (`_Exit`), which skips the exit guard. Process mode is the isolated option.
- The process-mode child gets a cleared environment (only two Lean runtime settings) but no OS sandbox (seccomp, `sandbox-exec`, a separate user). That would be the next step before running policies you didn't write.
- Everything was verified on macOS arm64 only. Neither mode has been run on Linux; dylib mode there also has the TLS issue noted above.
- `.policy-cache/` is never pruned.

## Licenses

This repository is licensed under Apache-2.0 ([LICENSE](LICENSE)). Copyright DFST.

**GMP is a dependency of Lean, not of this repository.** This repository depends on Lean, and Lean's runtime depends on GMP. The repository contains no GMP in any form. The CLI binary built from it contains nothing from Lean's toolchain: no Lean runtime, no GMP, and none of libuv, mimalloc or CaDiCaL (checked with `nm` and `strings`). GMP and the other libraries Lean bundles (the tables below) come with Lean's official toolchain, which you install with elan, and Lake links them into the artifacts it builds from that toolchain on your Mac. Homebrew's `elan-init` formula also installs Homebrew's own `gmp`, `openssl@4` and `coreutils` packages; elan does not link them and this repository does not use them.

The tables below cover Lean v4.36.0 and elan 4.4.0/4.5.0. "Checked" means inspected on the installed macOS arm64 toolchain or on artifacts built here (with `otool -L`, `nm`, `strings`). "Upstream" means taken from Lean's v4.36.0 sources and build scripts. "Inferred" means not directly confirmed. This is not legal advice.

### The CLI binary

What `cargo build --release` produces, about 6 MB on macOS arm64 (checked):

| Part | License |
|---|---|
| This repository's Rust code | Apache-2.0 |
| 72 third-party crates, listed with their license texts in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) | 57 are MIT OR Apache-2.0. MIT: `generic-array`, `strsim`, `zmij`. ISC: `libloading`, `rustls-webpki`, `untrusted`. BSD-3-Clause: `curve25519-dalek`, `ed25519-dalek`, `subtle`. Apache-2.0: `blst`, `flagset`. Apache-2.0 AND ISC: `ring`. Apache-2.0 OR ISC OR MIT: `rustls`. Unlicense OR MIT: `memchr`. CDLA-Permissive-2.0: `webpki-roots` (certificate data) |
| C and assembly code compiled from two of those crates | `blst`: Apache-2.0 (Supranational). `ring`: Apache-2.0 AND ISC, including code derived from BoringSSL and fiat-crypto |
| The Rust standard library (`std`, `core`, `alloc`) and `compiler_builtins` | MIT OR Apache-2.0, except the Unicode data tables in `core`: Unicode-3.0 (Copyright © 1991-2024 Unicode, Inc.); `compiler_builtins`: MIT AND Apache-2.0 WITH LLVM-exception AND (MIT OR Apache-2.0) |
| `crates/crypto-witness/certs/digicert-trusted-root-g4.der` | DigiCert's public root certificate, as shipped in operating-system trust stores |
| Dynamic links | macOS `libSystem` and `libiconv` only |

Anyone who distributes the CLI binary ships `LICENSE` and `THIRD-PARTY-NOTICES.md` with it.
- `python3 scripts/third-party-notices.py` regenerates the notices from `Cargo.lock`: the crates built into the binary for `aarch64-apple-darwin` and `x86_64-apple-darwin`, leaving out proc-macros, which run only at compile time. `--check` reports whether the file is current.
- The file holds every license file those crates ship, each distinct text once. It includes the full CDLA-Permissive-2.0 text, which `webpki-roots` requires with every copy of its data.
- It also lists the copyright lines in the sources of the crates that offer neither Apache-2.0 nor the Unlicense (`ring`, `rustls-webpki`, `untrusted`, the dalek crates and others), the upstream code `zmij` ports, and the Rust standard library's notices, including the Unicode-3.0 text for `core`'s Unicode tables.
- A release binary records the paths it was built from (panic locations under `~/.cargo` and `~/.rustup`). To keep your home directory out of a binary you share, build it with `RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$HOME/.rustup=/rustup --remap-path-prefix=$PWD=." cargo build --release`.
- `unicode-ident` (also Unicode-3.0) runs only at compile time and is not in the binary.

### Lean tools and libraries this demo uses

You install these with elan from Lean's releases. This repository neither contains nor distributes them.

| Component | Role here | License | Basis |
|---|---|---|---|
| elan | Installs the toolchain; runs `lean` and `lake` | MIT OR Apache-2.0 | upstream (Cargo.toml) |
| ↳ Homebrew build of elan | — | Links macOS's own `libcurl` and `libiconv`. Statically contains Rust crates (curl bindings, flate2, tar, zip and others, not enumerated here). No OpenSSL. The formula also installs Homebrew's `gmp`, `openssl@4` and `coreutils` packages as dependencies, which the elan binary does not link | checked |
| ↳ official elan release binaries | — | Vendor OpenSSL 3.6.x (Apache-2.0), plus libcurl and zlib per elan's Cargo.lock | upstream / inferred |
| Lean 4 compiler and Lake (`lean`, `lake`) | Build the policy. `leanc` and `leanmake` ship with them but are not used | Apache-2.0 (copyright in the source headers: Microsoft Corporation, Lean FRO, Amazon.com and other contributors) | checked (`LICENSE` in the toolchain) |
| `libLake_shared` | Not linked: dropped with `-dead_strip_dylibs` | Apache-2.0 | checked |
| Lean runtime (`libleanrt`, `libleancpp`) and the core libraries Init, Std and Lean, including `Lean.Data.Json` | Statically in `policy-host`; through `libleanshared` in dylib mode | Apache-2.0 | checked |
| `libleanshared.dylib` | Loaded at run time by the dylib; on macOS it is the plugin's only Lean dependency. The empty stubs `libInit_shared`, `libleanshared_1` and `libleanshared_2` are on the link line, but `-dead_strip_dylibs` drops them | Apache-2.0, plus the third-party code listed below | checked |
| `lean.h`, `lean/mimalloc.h` | Headers the C shim compiles against | Apache-2.0; mimalloc.h is MIT | checked |
| Bundled LLVM 23.1: `clang`, `ld64.lld` / `ld.lld`, clang headers | Lake compiles Lean's generated C and links the artifacts with them (the CLI itself is linked by Rust's linker, the system `cc`) | Apache-2.0 WITH LLVM-exception; some older LLVM code is under the University of Illinois/NCSA license | checked (`LICENSES`) |
| `lib/libc/libSystem.tbd` (macOS) | Link-time stub that `-lSystem` resolves to in Lake links (`--sysroot <toolchain>`); not copied into the artifacts | Apple SDK terms | checked |
| `lib/libc/libc++.dylib` (macOS) | Link-time `-lc++` in Lake links (an LLVM libc++ whose install name is `/usr/lib/libc++.dylib`); at run time macOS's own libc++ is used | Apache-2.0 WITH LLVM-exception | checked |
| Host C compiler (`cc`; Apple clang on macOS) | Compiles `lean/c/policy_shim.c`, `blst` and `ring`, and links the CLI | the host toolchain's own license; not part of Lean | checked |

### Third-party code inside the Lean artifacts built on your Mac

| Component | Version | License | In `policy-host` (process mode) | In the dylib setup |
|---|---|---|---|---|
| mimalloc | 3.4.5 | MIT | static | inside `libleanshared` |
| GNU MP (GMP) | 6.3.0 | LGPL-3.0-or-later OR GPL-2.0-or-later | static | inside `libleanshared` |
| libuv | 1.52.1 (macOS), 1.48.0 (Linux) | MIT AND ISC AND BSD-2-Clause | static | inside `libleanshared` |
| CaDiCaL | 2.1.2 | MIT | static | inside `libleanshared` |
| compiler-rt builtins | LLVM 23.1 | Apache-2.0 WITH LLVM-exception | macOS: **not present** (builtins come from the OS's libSystem); Linux: static (inferred) | macOS: not present; Linux: static (inferred) |
| MurmurHash2 (runtime hashing) | — | public domain (inferred) | static | inside `libleanshared` |
| OpenSSL | — | Apache-2.0 | **not present** (no OpenSSL symbols) | **not present** in `libleanshared` |
| macOS `libc++`, `libSystem` | system | part of macOS | dynamic | dynamic |
| Linux only: libc++, libc++abi, libunwind | LLVM 23.1 | Apache-2.0 WITH LLVM-exception | static in `policy-host` (upstream) | inside `libleanshared` (upstream) |
| Linux only: glibc start-up objects and `libc_nonshared` | 2.26 | LGPL-2.1-or-later, with the FSF's permission to link | static in `policy-host` (upstream) | — |
| Linux only: system glibc | system | LGPL-2.1-or-later | dynamic | dynamic |

The dylib file itself contains only this demo's compiled Lean modules and the C shim. None of GMP, libuv, mimalloc, CaDiCaL or compiler-rt is in it; that was checked with `nm`.

### Also in the toolchain download, not used by this demo

- `leantar`, `lean4lean`, `nanoda`, `con-leche`, `con-ron` and `lean-beam` are Apache-2.0. Their own bundled dependencies (Rust crates, and musl in `leantar`) are not listed here.
- `cadical` (the binary) is MIT.
- `libLLVM`, `libclang-cpp` and `llvm-ar` are Apache-2.0 WITH LLVM-exception.
- The static `libssl.a` / `libcrypto.a` are OpenSSL, Apache-2.0. `lib/lean/libLake.a` and `libLeanExport.a` are Apache-2.0.
- The other tools in `bin/` (`leanchecker`, `leanchecker-paranoid`, `leanexport`, `leanir`, `beam-daemon`, `lean-beam-mcp`, plus the unused `leanc` and `leanmake`) are Apache-2.0 under the toolchain `LICENSE`. `lib/lean/libmimalloc_paranoid.a` is MIT.
- The Linux archive includes:
  - a glibc link sysroot: LGPL-2.1-or-later;
  - `libgcc_s` and `libatomic`: GPL-3.0-or-later WITH GCC-exception-3.1;
  - `zlib`: Zlib.

### Notes

- **Where the license texts are.** The toolchain ships `$(lean --print-prefix)/LICENSE` (Apache-2.0) and `LICENSES`. `LICENSES` covers LLVM (including the legacy NCSA text), glibc, GMP (the LGPLv3 text), CaDiCaL and the bundled Lean tools. It does **not** cover libuv, mimalloc, OpenSSL, zlib or MurmurHash2, so the notices above come from those projects.
- **If you redistribute Lean, or what Lake built.** This repository ships source code only, and its CLI binary contains no GMP, so neither carries GMP's terms. They apply to whoever redistributes Lean's toolchain or a Lake-built artifact that contains GMP: a `policy-host` binary, a dylib together with `libleanshared`, a copied `.policy-cache/`, or an image or installer that holds any of these. Under GMP's LGPL-3.0 option that means:
  - a prominent notice with each copy that GMP is used in it, and that GMP and its use are covered by the LGPLv3;
  - copies of the LGPLv3 **and** GPLv3 texts (Lean's `LICENSES` has only the LGPLv3);
  - a way for users to relink against a modified GMP: for `policy-host`, the Lean sources and build files, or the object files and static libraries it links; for `libleanshared`, Lean v4.36.0's sources and build scripts, or the toolchain's static libraries in `lib/lean`;
  - GMP's **corresponding source**: the exact 6.3.0 source that was linked, with any patches or build scripts, shipped with the binary or offered from a place the distributor keeps available (LGPLv3 §4(d)(0), GPLv3 §6). The shared-library alternative (§4(d)(1)) doesn't apply, because GMP is linked statically into both `policy-host` and `libleanshared`;
  - terms that do not forbid modifying the binary, or reverse engineering it to debug such modifications (LGPLv3 §4);
  - more only in two cases: GMP's copyright notice, if the program displays copyright notices while it runs (§4(c)), and installation information, if it ships inside consumer hardware (§4(e)).
- **Other notices.** Lean-built artifacts also contain mimalloc (MIT) and libuv (MIT, ISC and BSD-2-Clause), whose notices Lean's `LICENSES` lacks; CaDiCaL's MIT notice is in it. The CLI binary needs only `LICENSE` and `THIRD-PARTY-NOTICES.md`.
- **Bundled versions change between releases.** Lean's macOS releases take GMP, libuv and OpenSSL from Homebrew, so these versions can change with each Lean release. Re-check them when you bump `lean/lean-toolchain`.
- **The pinned certificate.** `crates/crypto-witness/certs/digicert-trusted-root-g4.der` is DigiCert's public root certificate, compiled into the CLI to check timestamp tokens. It is not in the Mozilla list that `webpki-roots` carries.
- **The root store.** `webpki-roots` carries Mozilla's CA certificate list, derived from the CCADB, under CDLA-Permissive-2.0; the agreement text is in `THIRD-PARTY-NOTICES.md`.
- **The recorded witness.** `crates/price-oracle/tests/fixtures/witness-2026-12-03.json` holds public data recorded from the live services: two exchange price responses, their certificate chains, a timestamp token and a Sui checkpoint. Only tests read it; it is not in the binary.

### Rust crates

Direct dependencies of the three workspace crates:

| Crate | Version | License | Used by |
|---|---|---|---|
| anyhow | 1.0.105 | MIT OR Apache-2.0 | CLI |
| base64 | 0.22.1 | MIT OR Apache-2.0 | all |
| blst | 0.3.17 | Apache-2.0 | crypto-witness (Sui BLS) |
| clap | 4.6.9 | MIT OR Apache-2.0 | CLI |
| cms, cmpv2, x509-tsp | 0.2.3, 0.2.0, 0.1.0 | Apache-2.0 OR MIT | crypto-witness (timestamps) |
| const-oid, der, spki, x509-cert | 0.9.6, 0.7.10, 0.7.3, 0.2.5 | Apache-2.0 OR MIT | crypto-witness |
| ed25519-dalek | 2.2.0 | BSD-3-Clause | CLI, crypto-witness |
| getrandom | 0.2.17 | MIT OR Apache-2.0 | CLI, price-oracle |
| hex | 0.4.3 | MIT OR Apache-2.0 | all |
| libc | 0.2.191 | MIT OR Apache-2.0 | CLI |
| libloading | 0.8.9 | ISC | CLI (dylib mode) |
| p256 | 0.13.2 | Apache-2.0 OR MIT | CLI, crypto-witness |
| rustls | 0.23.47 | Apache-2.0 OR ISC OR MIT | price-oracle (TLS, with the ring provider) |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 | crypto-witness |
| rustls-webpki | 0.103.17 | ISC | crypto-witness (chains) |
| serde, serde_json | 1.0.229, 1.0.154 | MIT OR Apache-2.0 | all |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | all |
| wait-timeout | 0.2.1 | MIT/Apache-2.0 | CLI |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 | crypto-witness, price-oracle |

`Cargo.lock` lists 110 third-party crates. 107 of them are built for some target, as normal or build dependencies; the other 3 (`pkcs8`, `tls_codec`, `tls_codec_derive`) are locked but never built. 72 are compiled into the macOS binary. By license, all 110:
- MIT OR Apache-2.0 (in either order, including `MIT/Apache-2.0`): 92 crates.
- ISC: `libloading`, `rustls-webpki`, `untrusted`.
- BSD-3-Clause: `curve25519-dalek`, `ed25519-dalek`, `subtle`.
- MIT: `generic-array`, `strsim`, `zmij`.
- Apache-2.0: `blst`, `flagset`.
- Apache-2.0 AND ISC: `ring`.
- Apache-2.0 OR ISC OR MIT: `rustls`.
- CDLA-Permissive-2.0: `webpki-roots`.
- Unlicense OR MIT: `memchr`.
- MIT OR Apache-2.0 OR BSD-1-Clause: `fiat-crypto`.
- (MIT OR Apache-2.0) AND Unicode-3.0: `unicode-ident`.
- Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT: `wasi`.

To list them yourself:

```sh
cargo metadata --format-version 1 | python3 -c 'import json,sys; m=json.load(sys.stdin); ws=set(m["workspace_members"]); [print(p["name"], p["version"], p["license"]) for p in m["packages"] if p["id"] not in ws]'
python3 scripts/third-party-notices.py --check     # the crates in the binary, against THIRD-PARTY-NOTICES.md
```
