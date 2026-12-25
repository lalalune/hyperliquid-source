# RE-007-i3920: pdi user refresh (node #115 0x2a88380)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 3920 (dex-registry part list,
shape `6654c28858`). Independent Rust under MIT.

## Result

One newly registered window, compiled from source with rustc 1.95.0 (opt-level 3, codegen-units 16, thin-local LTO, overflow
checks, `-C llvm-args=-import-instr-limit=50`) and compared with node #115:

| Window | Bytes | Raw equal | Component |
| --- | ---: | ---: | --- |
| `0x2a88380..0x2a88641` | 705 | 677 | dex-registry |

The compiled body has the node's length and agrees with it outside the nine relocated fields recorded in `census.json`. Each
relocated field of the node body points at a function or GOT slot (operand check of `RE-008-alt-state-decoders/census.py`):

| Offset | Kind | Node target |
| --- | --- | --- |
| +0x3d | PLT32 call | 0x2a83ef0 first update (2718 B, not registered; owners.tsv: lead dex-registry, inlined Locations) |
| +0xb1, +0x1d6, +0x2ae | PLT32 call | 0x2aae850 drop of the 0x70-byte error (registered exact copy of 0x29ec3c0) |
| +0xea | PLT32 call | 0x35bf460 btree `search_tree` (registered rust-alloc dependency window) |
| +0x10a | PLT32 call | 0x4556410 `VecDeque::binary_search_by` (registered rust-alloc dependency window) |
| +0x162, +0x23a | PLT32 call | 0x2a8bc40 kind update (433 B, owner unknown, not registered) |
| +0x206 | GOTPCRELX call | slot 0x64e7180 (RELATIVE 0x369b360), the second membership check |

The numbers are in `offline.log` (clean build, `build.py --write`, `--verify --rebuild`, `--verify`, `negative.sh`).

## Observations (binary)

- Arguments: rdi = state, rsi = pointer to a 20-byte value (passed indirectly, by value), rdx = id, rcx and r8 forwarded.
- 0x2a83ef0 is called with (out, state, the incoming 20-byte pointer, id, rcx, r8, None, 0). The incoming pointer is passed
  without a copy. A result tag other than 0x1a2 (Ok) moves the 0x70-byte error to a second slot and drops it through 0x2aae850.
- The id is then stored to an 8-byte stack slot and looked up in the L1Map at state +0x6c8 (Small deque through 0x4556410 with
  (ptr, len) at +0x6d0/+0x6d8; Large btree through 0x35bf460). Not found returns.
- 0x2a8bc40 is called with (out, state, pointer to a fresh copy of the 20-byte value, id, 2, None, 2, 3). Its error is dropped.
  This copy has its own frame slot (+0x100), separate from both 0x70-byte slots.
- The GOT check gets (state +0x670, pointer to another copy, id, 1) and returns a bool. False returns.
- 0x2a8bc40 is called again with kind 1, now with the incoming 20-byte pointer itself (no copy); its error is dropped.
- The sibling functions 0x55883a0 and 0x5588670 have the same instructions with other callees (0x55806e0 / 0x5580d10,
  0x5609df0 / 0x5609fb0, drop 0x5630000). They are not registered here (the hourly copy job handles copies).

## Inferences (codegen-constrained, not proven source text)

- The 20-byte value (an address) is not borrowed anywhere in the function: the first callee takes it by value and does not
  write it, so LLVM passes the caller's pointer. The last use is a move, so the last update gets the pointer as well. With a
  borrow (`&user` to the first callee) rustc copies it before the last call (lab result).
- Both kind updates go through a small helper `set(st, user, id, kind)` that MIR does not inline and LLVM does. The copy of the
  address made for the helper call then lives across the helper's whole inlined body, which is why it gets its own frame slot.
  With `#[inline]` on the helper, or without the helper, the copy shares a 0x70-byte slot and the body is 699 B.
- The key is a temporary (`&{ id }`), not a borrow of the parameter: a borrowed parameter is spilled at entry.
- Names (`refresh`, `inner`, `apply`, `set`, `check`), the state layout outside the read offsets, the error enum and the
  stand-in bodies of the callees are inventions of the harness and get no credit.

## Build conditions

`-import-instr-limit=50` lowers ThinLTO's import limit (default 100), as in RE-010-node115-exchange-bole-order. At the default
the btree search is inlined (see `offline.log`). The node may reach the same result through its own unit layout; this was not
established. It is a build device, not a claim about the node's flags.

## Negative results

`negative.sh` rebuilds a scratch copy of the harness per variant and prints the size of `pr_dex::refresh` (node: 705 B). The
sizes are in `offline.log`: without the import limit, `#[inline]` on `set`, the first update written without the helper, and
the key borrowed from the id parameter.

## Reproduce

Needs rustc 1.95.0 and no network. No captured code is run.

```sh
cd research/work-items/RE-007-i3920-pdi-refresh/harness
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$T RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=50" cargo +1.95.0 build --release --offline --locked
cd .. && python3 -B build.py --verify --rebuild $T/release/deps
python3 -m unittest tests.test_pdi_refresh_115
```

No gate changes. The `dex-registry` identity gate stays false. Ownership is not proved: owners.tsv lists all three copies as
unknown (callers with different owners); the window goes to dex-registry from the part allocation and the first callee's lead.
