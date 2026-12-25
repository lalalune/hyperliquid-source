# RE-001 node #115: six lock scopes with the tracker body (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which build input separates the four owning scopes left open by
[lock-vec-scope](../RE-001-node115-foundation-lock-vec-scope/README.md) and
[lock-sender-scope](../RE-001-node115-foundation-lock-sender-scope/README.md) from the matched ones, and what are the
two named scopes in `node/src/stream_msg.rs`?

## Result

| Start | Bytes | Raw equal | Scope |
|---|---:|---:|---|
| 0x4fb98f0 | 2,333 | 2,010 | `ClientBlock::hash_quorum`, folded into a function taking `&Arc` |
| 0x4fba2f0 | 2,375 | 2,066 | `ClientBlock::compute_abci_greeting`, same form |
| 0x4f122c0 | 2,613 | 2,271 | closure owns a vector of 24-byte elements |
| 0x4f152a0 | 2,613 | 2,272 | second instance of the same shape |
| 0x4f18bd0 | 2,602 | 2,267 | closure owns an optional shared payload and text |
| 0x4f23720 | 2,579 | 2,256 | closure owns the 64-byte snapshot |

Six complete `.eh_frame` functions, 15,115 bytes. All bytes outside the recorded relocation fields are equal, each
field resolves to the address bound to its symbol in [cases.json](cases.json), and unwind programs and exception
tables are identical. Thread-local loads are the psABI rewrite of the object's instruction, at offsets -0x1180 (held
stack) and -0x488 (Rayon worker).

## Observations

* The open residual was the pad after the stack copy of the recursive path. The earlier probes replaced
  `held.borrow().clone()` by `as_slice().to_vec()` and then kept the thread-local offset in a register there. With
  `LocalKey::with` in the codegen unit of the scope, plain `clone()` gives the target in all six functions. With
  `to_vec()` in the same harness the three shapes tried are 2,597, 2,595 and 2,575 bytes and show the old pad.
* The first two pass a 24-byte site whose first word is zero, then a string. This fits an enum of a code location and
  a name with the null file pointer as niche. The names are the strings at 0x919b54 and 0x919b6c. Both scopes store
  their own call site, lines 121 and 127 of `node/src/stream_msg.rs`, and pass `allow_rayon` as false.
* The lock tracker's `LockId` sits at +0x130 of the profiled lock, directly behind the tracking state.
* 0x4f23720 drops a map with 40-byte rows at +0x10 of its environment. This is the layout of the snapshot returned by
  0x4fbcb40, so the closure at 0x4fcc810 consumes such a snapshot or a type with the same drop.
* 0x4f18bd0 releases the shared payload at +0x20 before the text at +0x00, with one word at +0x18. A struct of a
  `(u64, Arc)` pair followed by a `String` gives this layout and order.

## Limits

* Environment, result and payload types are stand-ins that fix size, offsets, niche and ownership. The closures called
  by the last four scopes (0x4fcb590, 0x4fcac10, 0x4fcbe60, 0x4fcc810) are bound by address and not compared.
* The scopes are methods of a trait implemented for `LocalKey` only to choose the codegen unit. In the node the unit
  comes from the size of the crate. The blank lines in `stream_msg.rs` only place the two calls.
* The four panic locations are bound by address. Their line numbers differ, as `lock_id.rs` is a shortened copy.
* `harness/base` copies the tracker of `src/node115-base/src/lock_id.rs` as of the lock-snapshot packet. The allocator
  is a shim with the call shape of jemalloc; its symbols are never linked.
* The component follows RE-001-node115-function-owners, where all six are leads. The tracker body itself is
  `base/src/lock_id.rs` by the file name in its diagnostics.

## Reproduce

From the repository root, rustc 1.95.0. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles twice, each time
with a new empty `CARGO_HOME`, and requires equal functions.

```sh
p=research/work-items/RE-001-node115-alt-dec24-quorum-scopes
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_quorum_scopes_115.py
```

`offline.log` holds the output.
