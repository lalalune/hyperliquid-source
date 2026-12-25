# RE-011 · #3922 · Balance and storage slot reads under the shared state lock

- Component ID: `evm-rpc`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source: independently written MIT Rust, extending the harness of
  [RE-011-i3922-transaction-count-read](../RE-011-i3922-transaction-count-read/README.md).
- Claim status: partial identity evidence. Two functions become relocation-qualified windows. No
  gate changes, and `identity` stays false.
- Included: the two lock callbacks below. Excluded: their out-of-line callees, which the harness models.

## Result

| Function | FDE | Bytes | Raw equal | Relocation fields | Other differences | LSDA |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `eth_getBalance` read body | `0x2a3e430..0x2a3eb51` | 1,825 | 1,642 | 46 | 0 | 60 B equal |
| `eth_getStorageAt` read body | `0x2a39b80..0x2a3a2c0` | 1,856 | 1,681 | 44 | 0 | 72 B equal |
| control: `eth_getTransactionCount` read body | `0x2a47710..0x2a47da3` | 1,683 | 1,500 | 46 | 0 | 60 B equal |

The control is already registered by the earlier packet and is not claimed again. It shows that one
source still reproduces it together with the two new functions. Each new function has two direct call
sites, both in its registered handler: `0x2a2b975` and `0x2a2c0a4` in `0x2a2b890` for the balance,
`0x2a1f49d` and `0x2a1fbc4` in `0x2a1f3b0` for the slot.

## Observations

- Both take an output pointer in `rdi` and a capture in `rsi`. The balance capture is lock, address,
  site. The storage capture is lock, address, selector, site.
- Balance: `0x3d48970` is called with the table at chain+0x1c98 and a copy of the address. Result
  tag 2 is an error. Its owned payload is freed and the balance is zero, the same as for an absent
  account (tag 0). A present account gives the 32 bytes at account+0. The nonce read uses account+0x40.
- Storage: selector tag 1 is read as four limbs at +8. Any other tag is read as 32 big-endian bytes at
  +1. Both forms reach the same `U256`. `0x43c89a0` is called through `.got` slot `0x64e7060` with the
  state at chain+0x1c78. The returned limbs are byte-swapped and reversed into 32 big-endian bytes
  while the lock is still held.
- `storage` does not leave the output pointer in `rax`. A by-value 32-byte return compiled here does
  (`mov rax, r12`), and with a by-value return neither function matches.

## Inferences

- The blocked-writer overlap is computed by a non-generic function of another crate, imported by
  ThinLTO. When the helper is inlined earlier, `storage` has the same size but the four `bswap`
  instructions of the tracked arm come out in the opposite order. The balance and nonce readers match
  either way, so only the storage reader distinguishes the two forms.
- Balance goes through a helper that turns the lookup result into an optional account; the nonce reader
  gives 1,635 bytes through that helper and matches with the earlier packet's direct match. Names of types, fields and helpers are not in
  the binary.

## Unknowns and limits

Bodies of the lookups, sampler, reporter and lazy initialisers are models. CFI programs and linked
placement are not compared here. A match does not prove the original source text.

## Controls

[variants.py](variants.py) rebuilds four wrong sources (results returned by value, overlap helper always
inlined, lookup error matched without binding it, little-endian slot value) and requires each named
function to be rejected while the unaffected ones still match. It also corrupts the opcode, a
relocation, a symbol binding, a constant, a panic path and the LSDA of every function: 18 rejections.
Five harness tests cover the layout, balance limits, absence and errors, the slot byte order, both
selector forms, and guard release on unwind. Only the harness runs. The node is never executed.

## Reproduce

Python 3 with pyelftools, rustc 1.95.0 (59807616e), offline registry. The versions and checksums are in
[Cargo.lock](harness/Cargo.lock) (alloy-primitives 1.7.3, ruint 1.18.0, parking_lot 0.12.3, anyhow 1.0.105).

```sh
p=research/work-items/RE-011-i3922-account-read-callbacks
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Results are kept in [records.json](records.json) and [offline.log](offline.log).
