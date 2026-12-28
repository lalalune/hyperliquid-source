# RE-012 #3927: gossip signer-set outer fold (`0x543d120`)

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**, **zero `-C llvm-args`**) byte-for-byte reconstruction of Hyperliquid Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE `0x543d120..0x543d2a3` (**387 B**, FDE `#105966` @ `0xf7ef44`, `NO-LSDA`, `node-runtime` / `#3927`).

## Matched Function

| Target VA | Size | Non-reloc bytes | Relocations | Unwind / LSDA | Direct callers |
|---|---:|---:|---:|---|---|
| `0x543d120..0x543d2a3` | 387 B | **375 / 375 (100.00%)** | 3 / 3 exact | **57 / 57 B CFI exact (59 B raw)**, `NO-LSDA` | `0x5b2ac16` (`0x5b2aa70..0x5b2b150`) |

Closes the outer fold previously analyzed without a byte match in `RE-012-node115-gossip-signer-set-fold`, pairing with the already-matched inner fold `0x543d2b0` from `RE-012-i3927-node-runtime-1226-peers`.

## Behaviour

`<Map<Take<Rev<LocalIter>>, _> as Iterator>::fold` walks up to the last 2 entries of the checkpoint history `L1Map<u64, Checkpoint>` in reverse:

1. Copies the 80-byte `Take<Rev<LocalIter>>` state onto the stack (`[rsp..rsp+0x50]`) and exits immediately if the take counter `[rsp+0x48]` is `0`.
2. On each iteration, dispatches on the `LocalIter` tag (`[rsp] == 2` for `VecDeque::Iter` over 80-byte `(u64, Checkpoint)` ring rows with value at `+8`, otherwise `btree_map::Iter::next_back` at `0x514e680`), decrements `[rsp+0x48]`, loads `*chain` from `[r13]`, and invokes `validator_weights_by_signer` (`0x4224b30` via GOT `0x64e8d08` hoisted into `rbp`) with `(sret=[rsp+0x50], checkpoint, *chain, ctx)`.
3. Converts the returned 32-byte `L1Map<Address, u64>` (`i64::MIN` discriminant for `BTreeMap`, otherwise `VecDeque`) into the 72-byte `Owned<Address, u64>` iterator directly in `[rsp+0x50..rsp+0x98]` and calls the inner fold `0x543d2b0` to insert all signer addresses into the `BTreeSet<Address>` in `rbx`.

## Verified Relocations (`3 / 3`)

| Offset | Kind | Target VA | Identity |
|---:|---|---:|---|
| `+0x05b` | `R_X86_64_GOTPCREL*` | `0x64e8d08` -> `0x4224b30` | `validator_weights_by_signer` (`node115-staking-weight-boost-4224b30`) |
| `+0x0b6` | `R_X86_64_PLT32` | `0x543d2b0` | `Map::fold` over owned `L1Map<Address, u64>` (`s1226-node-runtime-01-543d2b0`) |
| `+0x114` | `R_X86_64_PLT32` | `0x514e680` | `btree_map::Iter::next_back` (`node115-w20-sysroot-mono-514e680`) |

## Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--edition=2024`, `-Copt-level=3 -Coverflow-checks=true`, `0` external crates, `0 -C llvm-args`, `#![forbid(unsafe_code)]`.
- Verify full rebuild, determinism, unit tests, unwind table, relocations, caller, and 375 bit-flip controls:
  ```bash
  python3 -B research/work-items/RE-012-i3927-gossip-signer-set-fold-543d120/verify.py
  python3 -O -B -m unittest tests/test_gossip_signer_set_fold_543d120_115.py
  ```
