# RE-001 node #115: two named lock scopes with the tracker body (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: what are the two named scopes in `node/src/stream_msg.rs`, and which source form gives their recursive path?

## Result

| Start | Bytes | Raw equal | Scope |
|---|---:|---:|---|
| 0x4fb98f0 | 2,333 | 2,010 | `ClientBlock::hash_quorum`, folded into a function taking `&Arc` |
| 0x4fba2f0 | 2,375 | 2,066 | `ClientBlock::compute_abci_greeting`, same form |

Two complete `.eh_frame` functions, 4,708 bytes. All bytes outside the recorded relocation fields are equal, each
field resolves to the address bound to its symbol in [cases.json](cases.json), and unwind programs and exception
tables are identical. Thread-local loads are the psABI rewrite of the object's instruction, at offsets -0x1180 (held
stack) and -0x488 (Rayon worker).

## Observations

* The open residual was the pad after the stack copy of the recursive path. The earlier probes replaced
  `held.borrow().clone()` by `as_slice().to_vec()` and then kept the thread-local offset in a register there. With
  `LocalKey::with` in the codegen unit of the scope, plain `clone()` gives the target in both functions.
* The first two pass a 24-byte site whose first word is zero, then a string. This fits an enum of a code location and
  a name with the null file pointer as niche. The names are the strings at 0x919b54 and 0x919b6c. Both scopes store
  their own call site, lines 121 and 127 of `node/src/stream_msg.rs`, and pass `allow_rayon` as false.
* The lock tracker's `LockId` sits at +0x130 of the profiled lock, directly behind the tracking state.

## Limits

* Environment, result and payload types are stand-ins that fix size, offsets, niche and ownership. The reads called
  by the scopes (0x4fbd920, 0x4fc7f80) are bound by address and not compared.
* The harness also builds the owning scopes 0x4f122c0, 0x4f152a0, 0x4f18bd0 and 0x4f23720. They are not claimed here,
  because `research/byte-windows/serialization-mod-dec24-lock-scopes.json` already has them. They stay in the harness
  so that its codegen units do not change.
* The scopes are methods of a trait implemented for `LocalKey` only to choose the codegen unit. In the node the unit
  comes from the size of the crate. The blank lines in `stream_msg.rs` only place the two calls.
* The four panic locations are bound by address. Their line numbers differ, as `lock_id.rs` is a shortened copy.
* `harness/base` copies the tracker of `src/node115-base/src/lock_id.rs` as of the lock-snapshot packet. The allocator
  is a shim with the call shape of jemalloc; its symbols are never linked.
* The component follows RE-001-node115-function-owners, where both are leads. The tracker body itself is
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
