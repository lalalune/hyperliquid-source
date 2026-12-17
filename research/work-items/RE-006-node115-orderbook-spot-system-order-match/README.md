# RE-006: what do node #115 `0x2bedf20`, `0x54c8bf0` and `0x54c9200` do, and do they rebuild exactly?

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `origin/main @ 172f1acfdd`
- Claim status: observation (byte comparison) for the three windows; names and field meanings are
  inferences from layouts and call order. No gate is requested.
- Scope: the three complete FDEs below. Excluded: their callers and callees.

## Result

**3 windows / 4,620 B, complete FDEs, 0 non-relocation differences, 4,192 / 4,620 B raw-equal.**
First-party, rustc 1.95.0, ThinLTO, one codegen unit per module.

| Target FDE | Size | Spot books | Insert / settle / flush callee | Direct callers |
|---|---:|---|---|---|
| `0x2bedf20` | 1,540 | `+0x3ad8` | `0x23f0a80` / `0x22f09c0` / `0x241a3c0` | `0x2bdf8f0`, `0x2c01920` |
| `0x54c8bf0` | 1,540 | `+0x3ad8` | `0x5905cf0` / `0x5b03040` / `0x593cad0` | `0x54b66b0`, `0x54f1270` |
| `0x54c9200` | 1,540 | `+0x4648` | `0x590da50` / `0x5b03040` / `0x593be40` | `0x54a9c70`, `0x54efca0` |

The first two have the same body outside relocation fields; the third differs only in the books offset.

## Recovered semantics

`f(&mut exchange, spot_asset, px, sz, &origin, cause) -> Result<(u64, u64), OrderError>` places a spot
order owned by the fixed address `0xeeee...ee`:

1. Look up that address in the spot user map (`0x4716cc0`, exchange `+0x80 + 0x370`), or use the lazy
   empty state at `0x64fd958`. If its total of token 0 is not zero, force a static `LazyLock` and
   call GOT slot `0x64e78e0` with the spot state and two empty options.
2. Build a 0xe0-byte order: size tag 1 with `sz`, `px` at `+0x90`, the exchange clock in milliseconds
   (floored at 0) at `+0x98`, the caller's `cause` word at `+0x48`, the address at `+0xc8`, bytes
   `+0xb2` and `+0xdc` set to 1, every option empty.
3. Look up the 0x120-byte book. A missing book panics on `Option::unwrap` (`books.rs:19:47`).
4. Insert the order with an empty event vector.
5. On success, settle the returned 0x288-byte fills with the caller's origin, then sum their `u64` at
   `+0x268`. An overflow is reported through GOT slot `0x64e4ea8` and saturates.
6. Flush the events in both cases, so events queued by a failed insert are flushed too. The perp
   order-rest functions (`RE-006-node115-orderbook-perp-rest-match`) drop them instead.
7. Return the word at `+0x38` of the insert result with the sum, or the insert error.

## What the source shape had to get right

These are results about the original source, as far as codegen can show them:

- The error is bound out first (`let placed = match res { Ok(p) => p, Err(e) => break Err(e) }`) in a
  scope that ends before the flush. Handling success inside the match arm adds 15 bytes.
- The variant of `OrderError` that owns a string is neither first nor last. Otherwise the explicit
  `Ok` test in the flush cleanup pad disappears.
- The address is passed by value to the balance helper; by reference, the token key gets another slot.
- `prio` is declared after the owner and last byte but laid out before them, so the owner fields wrap a
  separate 0xb8-byte order core.

## Limitations

- Callees are placeholders. Call targets and other relocation fields are masked, not proven.
- `0x45584b0` is modelled as a local read-only search; its own window is registered elsewhere.
- Not established: what the address stands for, the meaning of `cause`, of bytes `+0xb2` / `+0xdc`, of the
  returned `+0x38` word, and of the GOT `0x64e78e0` call. Variant names and payloads of `OrderError`
  are placeholders. That `+0x268` is a notional is inferred from the overflow reporter.
- Static analysis only. The node binary was not executed.

## Commands

```sh
N=research/work-items/RE-006-node115-orderbook-spot-system-order-match
python3 $N/census.py --verify --rebuild
python3 -m unittest tests.test_orderbook_spot_system_order_match_115 -v
(cd $N && sha256sum -c MANIFEST.sha256)
```
