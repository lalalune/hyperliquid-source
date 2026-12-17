# RE-012 · #11361 · Main DEX limits

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

For `{"type":"perpDexLimits","dex":""}` on a configured local exchange,
the handler returns HTTP 200 with the four bytes `null`. The empty string
selects the Main clearinghouse. The null payload means that Main has no
HIP-3 limits. A failed lookup has its own path.

## Static observations

The existing [writer evidence](../RE-015-node115-perp-dex-limits-response/README.md)
identified the absent payload and left open which state produces it.
`observations.txt` follows the request into the registry and back. It
records ELF virtual addresses, complete FDE hashes, selected instruction
bytes, branch destinations and resolved relocations. There are no masks.

1. Request descriptor 32 names `perpDexLimits`. Arm `0x2976623` passes the
   DEX string through `0x29683d0`. The first poll checks a byte length
   below 101 at `0x2968854`. Slot 3 of the three vtables leads through
   `0x2968810`, `0x297e360` and `0x29789a0` to wrapper `0x29c3bc0`.
   Both calls to `0x2a44610` lead to a query of the state at +0xb00 by
   `0x297b8c0`.
2. At `0x297b8eb` the query calls `0x446af70` with the registry at
   state +0x1330 and the supplied name and length. Zero length goes to
   `0x446afee`. With a nonzero row count, this selects the first row
   and returns success tag 0x1a2. A nonempty name searches rows in
   0x510-byte steps, skipping Main at `0x446afc8`. On lookup failure
   `0x297b8f8` takes a separate edge that propagates the lookup result.
3. The successful query subtracts row +0x378 from zero. Signed overflow
   is possible only for the minimum signed 64-bit value. Its identity
   as Main follows independently from the MessagePack writer in the
   [clearinghouse packet](../RE-012-i11361-main-perp-dexs/README.md).
   For Main the jump at `0x297b913` falls through and `0x297b919`
   increments the register initialized at `0x297b8fa`. The word written
   at result +8 is thus 0x8000000000000001. The query returns success at
   `0x297bb1b`. The non-Main branch instead reads row +0x4a0.
4. The ready branch checks tag 0x1a2 at `0x29754a1`. The response tag
   38 selects `0x2ef6430` through the table at `0x642598`. The comparison
   at `0x2ef648b` uses that same absent word. Equality writes `null` and
   length four. The success status is 200 at `0x2ef6748`.

## Supported state

`PerpLedger::with_exchange` registers a single Main clearinghouse. The
test asks that actual registry to resolve names on a separate ledger
copy, then dispatches HTTP requests directly in process. It verifies the
exact body and an unchanged engine root. The handler reuses
`perp_dex_limits_json(None)` only for an explicit empty name with loaded
markets. Omitted or mistyped names retain 422. Unknown names and a ledger
without loaded markets retain the local 500 path.

The configured-market guard is a local availability rule. A native
zero-row registry takes the separate failure edge at `0x446aff3`.
This packet makes no native error-body claim. HIP-3 limit projection,
other response arms, full poll lifetimes, allocator failures and machine
code equivalence remain open. No window or completion gate changes.

## Reproduce offline

Run from the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and Rust 1.95.0. The artifact is only read statically. The Rust
tests run independent code and the existing loopback integration tests.

```sh
set -eu
p=research/work-items/RE-012-i11361-main-perp-dex-limits
m=research/work-items/RE-012-i11361-main-perp-dexs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
python3 -B "$m/replay.py" | diff -u "$m/observations.txt" -
python3 -B research/work-items/RE-015-node115-perp-dex-limits-response/verify.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
    --lib --test info_request --test info_state --test margin_table --test delegations
```

Fifteen one-bit mutations of selected instruction operands in memory
exercise the lookup, discriminator, tag and writer checks. The recorded
negative test ran with the new test alone on base
`fd44fbf7cfb6443732d87474ff0a1a1d5ee13cd5`.
