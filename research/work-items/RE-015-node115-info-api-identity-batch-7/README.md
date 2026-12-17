# RE-015 / #3921: which Rust source compiles to the cached user-role reply at `0x2969e50`?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: one complete FDE matches outside its relocation fields. No progress gate is requested.

| FDE | Harness function | Bytes | Other differences |
| --- | --- | ---: | ---: |
| `0x2969e50..0x296a38d` | `user_role` (async body) | 1,341 | 0 |

`verify.py` also checks every linked relocation destination, both lock labels, the query vtable, three
import slots, the twelve-byte `NaiveDateTime::MAX` literal at `0x4679d0`, and that rebuilt symbols and
node addresses correspond one to one. It checks these panic locations in
`info_server/src/abci_state_info_handler.rs`: 628:83 (this body), 633:14 and 648:31 (the lock calls).

## Observed behavior

The body reads the clock and copies the cache entry for the address under the lock. It returns the
cached role when the entry's time plus 120 seconds is later than now and its count is above 60.
Otherwise it awaits a fresh role and stores it with the time read at the start. The count carries over
only when the entry has the same date and hour; otherwise it restarts at zero.

The [freshness packet](../RE-001-node115-role-cache-freshness/README.md) established the thresholds and
branches. It left two points open, which are settled here:

- The sum is chrono's `checked_add_signed`, so 120 is in seconds. A sum outside the calendar becomes
  `NaiveDateTime::MAX`.
- `0x1567ad0` is the [calendar hour](../RE-001-node115-calendar-hour-identity/README.md).

The stored count is one higher and saturates (`0x2a5d2ff..0x2a5d309`, in the locked part of the update).
That part is read from the disassembly and is not compared here.

`src/info-api/src/role_cache.rs` implements the rule with boundary tests.

## What decided the source form

Each row changes one thing in the harness.

| Change | Bytes |
| --- | ---: |
| none | 1,341 |
| count from `if let` with a mutable local, not a labeled block | 1,272 |
| `saturating_add` marked `#[inline]` | 1,243 |
| `saturating_add` takes the time by value | 1,179 |
| `hour` marked `#[inline(never)]` | 1,296 |
| count assigned without the intermediate local | 1,280 |
| count tested before the expiry | 1,357 |

- The sum lives in another crate and is inlined at link time. This keeps the three pointers into the
  `MAX` literal, as in the [cooldown packet](../RE-010-i3919-exchange-cooldown-max-fallback/README.md).
- `hour` must be visible to link-time optimization. The compiler then sees that it does not keep its
  argument and passes the original copy of the cached time.
- The labeled block places the code after it behind the hour comparison. LLVM then leaves the seven
  cleanup blocks separate; with the `if let` form it merges them.

## Inferred or unresolved

- The labeled block is inferred from block order alone. Two `let else` spellings inside the same labeled
  block also gave the target bytes, so the original wording is open.
- Type, field and function names are inferred, except the two labels.
- The lock, the cache map, the role enum and the query are stand-ins with the observed call shapes.
  `hour` returns a plain string error instead of the node's error type. Their bodies are not compared.
- The harness polls the body from two functions so that it stays separate, as in the node.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). `chrono`, `num-traits` and `autocfg` come from the
vendored copies under `src/`. No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-7 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-7/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_7_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml role_cache
```

`offline.log` holds the recorded output, including the twelve rejected controls. The harness links
MIT/Apache-2.0 crates only.

Next question: which source produces the periodic task at `0x2a6a7e0`?
