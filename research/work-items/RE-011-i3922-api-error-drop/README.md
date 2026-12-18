# RE-011 · #3922 · Cleanup after JSON-RPC error conversion

Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice A. One new first-party FDE at **0x17041e0..0x170435b**.
The error converter calls it at 0x170514a on return and at 0x1705169
on unwind. Both call displacements are checked against the ELF.

## Evidence

| Function | Bytes | Raw equal | Equal outside relocations | New credit |
| --- | ---: | ---: | ---: | --- |
| API error drop at 0x17041e0 | 379 | 353 | 347/347 | 379 B |
| ErrorObject drop at 0x17046b0 | 74 | 66 | 66/66 | none |
| Nested error drop at 0x17049c0 | 226 | 210 | 210/210 | none |

The same Rust build emits all three bodies. The two helpers already have
registry entries. records.json retains their comparisons to check the
callee identities. Only the first 379 bytes of bodies.bin enter the shard.

The tag at +0 selects the following actions.

* For 0 through 35, the destructor loads the signed-offset table at
  0x47e1c0. Tags 21, 27, 29 and 30 release a buffer at +8. Tag 31
  releases one at +16. Tag 15 passes +16 to 0x17049c0. Tag 3 checks
  a nested discriminant at +16, then returns, calls the same helper
  or drops a boxed trait object. Tag 34 passes +24 to 0x17046b0.
  Remaining table entries return directly.
* Tag 36 uses a vtable to release a boxed value. Its landing pad and
  the tag 3 landing pad share deallocation logic. Alignment and size
  drive the flags passed through 0x64df4a0, which points to 0x635de30.
* Tags 37 and 38 return. Tag 39 reads a word at +8. Values 0 and 1
  return, 2 dispatches through the first pointer in the wrapped
  value's table, and 3 and 4 release buffers at +16.

All eight compiler relocation fields are four bytes wide with addend -4.
Five distinct symbols map one-to-one to five destinations. All 36 PC32
table entries select the same function-relative offsets after subtracting
the entry offset from each object addend. There are no referenced string
literals. All four LSDA call ranges and landing pad offsets agree at
0x197280. The recorded raw differences and masks come from unlinked
compiler sections. No operands are placed.

## Reproduce

From the repository root with Python 3, pyelftools 0.33, rustc 1.95.0
and the locked forwarder harness crates cached, run

```sh
p=research/work-items/RE-011-i3922-api-error-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=4 python3 -B "$p/verify.py" --rebuild
```

The verifier uses the offline locked RE-011-i3922-forwarder-response-drops
harness for bytes 1.11.1 and tikv-jemallocator 0.6.0. It compiles the
vendored anyhow 1.0.86 separately, then builds drop.rs as a static library
with edition 2021, ThinLTO, 16 codegen units, -O and overflow checks.
It extracts the complete destructor sections from the saved objects.
Neither captured code nor the model runs.

Two independent rebuilds in offline.log reject two source variants.
Moving the String from tag 21 to tag 20 gives **identical text** but
changes table entries 20 and 21. Removing one word before the tag 34
payload changes the instruction operand at +226. Further controls reject
a flipped opcode, exchanged helper references, a reversed table and a
truncated extent.

## Scope and inference

The MIT model adapts the nested layouts from RE-005-node115-error-drop-glue
and ErrorObject from RE-011-node115-evm-rpc-identity-batch-7. It replaces
the former tag 34 model with a two-word prefix and ErrorObject, and adds
the outer RPC cases. These payload types are consistent with cleanup.
The converter models only the subset it inspects. This packet distinguishes
the three owned detail cases by their release behavior. Exact Rust names,
the types of non-dropping fields, the original anyhow revision, actual
trait object instances, exception actions, CFI and whole-component
identity remain open.
