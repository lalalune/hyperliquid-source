# RE-009 #3923 · Resolving the indexed node metadata at ABCI startup

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, reference tree `7f21f18d2f`. This packet
asks what happens between the [startup compatibility check](../RE-009-abci-startup-version/)
and the [indexed metadata reader](../RE-008-i3916-indexed-node-metadata/).
The [foundation inventory](../RE-001-node115-foundation-owned-inventory/)
attributes the resolver to ABCI. This is one first-party window.

## Observations

At 0x595b0e7 the caller passes the loaded `node_metadata` object, a
zero-extended selector byte and zero ECX. It tests result tag 1 for
error, then compares the word at result +48 against the state version.
The callee is [0x50d9c50, 0x50da0d2), FDE 0x131aa28, LSDA 0x38c668.

| Step | Native evidence |
| --- | --- |
| Make bytes | Allocate 128 bytes at 0x50d9c78, serialize the value at input +48 via 0x50a3d90, test the capacity niche at 0x50d9ce0. |
| Digest | Call 0x64df488, read the two halves of the IV at 0x457ae0 and 0x457af0, then call 0x64df510 and 0x64df518. Drop the byte buffer before the predicates. |
| Guard A | At 0x50d9e0b pass the selector, slice words from +8 and +16, and a copy of the digest to slot 0x64e0ad0 targeting 0x1506e40. False selects the 22 bytes at 0x91c2d9. |
| Guard B | At 0x50d9e2d pass the same selector, slice words from +32 and +40, and the digest to slot 0x64e0af0 targeting 0x1507680. False selects the 22 bytes at 0x91c2ef. |
| Clone and decode | The six PC-relative entries at 0x91a380 select 0x50d9f40, 0x50d9e6b twice, 0x50d9eca, 0x50d9eb0 and 0x50d9eff. At 0x50d9f55 call 0x57c3920 with the owned value. Both JSON failure paths call 0x4ece7e0. |
| Compare index | Saved RCX equal to 1 enables the comparison of saved R8 against the decoded index. A mismatch formats the decoded value first, then the requested value, using the template at 0x43376d and the unsigned formatter through 0x64e0a98. |
| Return | On success the index reaches +8 and the last word of the metadata reaches +48. Errors share the write of tag 1 and the error pointer at +8. |

## Implementation and comparison

[resolve.rs](resolve.rs) uses a generic `Indexed<T>`, a selector byte,
an optional unsigned index and two external Rust predicates. It uses
the repository's metadata reader and licensed artifact types. The
inferred upload has two 24-byte vectors and an ordered JSON value.
The 72-byte row is a stride model only. Array contents, selector meaning,
signature rules, original names and crate boundaries remain unknown.
Both guard calls remain unresolved in the static library. Only the
test build supplies recorders that check the arguments, order and
scripted exits on synthetic data. No real signatures or keys are used.

The ordinary unkeyed BLAKE3 wrapper [digest.rs](digest.rs) compiles
as a separate rlib. The consumer uses a single codegen unit and
ThinLTO. Address-taken functions retain their argument conventions.
[replay.py](replay.py) checks two builds from fresh directories.
One of 17 equal-size #115 FDEs qualifies. The whole 1,154-byte STT_FUNC
has 1,040 raw-equal bytes and 1,038/1,038 outside the six PC32, nine
PLT32 and fourteen GOTPCREL fields. All fields are four bytes with
addend -4 except the second IV load, whose addend is +12.

Every field is checked against a decoded native operand and an object
symbol role. Replay checks all RELATIVE slots, the memcpy GLOB_DAT,
the unwind PLT, both halves of the 32-byte object IV, both failure
strings, the format template and all six local jump destinations.
The table check uses the separate rustc section's six PC32 relocations.
Inserting the observed reference VAs yields 1,154/1,154 bytes equal.
This is conditional on those placements. The object CIE, CFA, LSDA,
three call-site records, types and filters match with the personality
symbol bound to the observed 0x5cad7b0.

[census.json](census.json) records raw differences, fields, symbols,
both frames, helper comparisons and negative results. [bodies.bin](bodies.bin)
contains unmodified rustc output. The primary body starts at zero.
The following controls distinguish byte equality from binding identity.

| Offset | Control | Result |
| --- | --- | --- |
| 1154 | Mark the digest wrapper inline | 1,156 bytes, separate landing-pad jump. |
| 2310 | Invert the index comparison | 1,154 bytes, fixed byte 853 differs. |
| 3464 | Change the first diagnostic's label | Identical body, wrong object literal. |
| 4618 | Reference guard B in place of A | Identical body, wrong predicate symbol. |

Replay rejects single-bit changes at all 1,038 fixed positions, redirects
each of 29 operands, changes each jump table entry and tests a shortened
frame. [cases.rs](cases.rs) covers the two early exits, exact input
bytes in insertion order, absent and present indices at both ends of
the u64 range, two mismatch directions, all JSON variant classes,
and a different artifact type rejected before the optional check.

## Reproduce

From the repository root on Linux x86-64, use Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 with LLVM 22.1.2.
[run.sh](run.sh) builds dependencies offline under work/ using three
existing lockfiles pinned in the census. They supply blake3 1.7.0,
anyhow 1.0.86, tikv-jemallocator 0.6.0, serde 1.0.229 and serde_json
1.0.154 with preserve_order. [build.sh](build.sh) gives the full
edition 2024, PIE, opt-level 3, checked overflow and ThinLTO commands.
The captured node and the compile-only model never execute. Only the
independent tests run. Elapsed time is omitted from the test report.

```sh
p=research/work-items/RE-009-node115-abci-version-resolver
rustfmt +1.95.0 --edition 2024 --check "$p"/*.rs
bash "$p/run.sh" >work/version-resolver.log
diff -u "$p/offline.log" work/version-resolver.log
python3 -B tests/test_abci_version_resolver_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x50d9c50 --stop-address=0x50da0d2 artifacts/node/115/hl-node
```

Initial capture used `run.sh --write`. Replay allows rustc path hash
suffixes to vary via [stable_symbols](../RE-009-node115-abci-action-envelope/measure.py).

## Results and limits

In this build six additional complete helpers agree outside their own
relocations. These are the platform detector, BLAKE3 update and finalize,
`Vec<Value>` clone, conversion of the JSON error, and the string-slice
error constructor. No helper receives credit. The JSON writer measures
1,441 against 1,842, the [ordered-map clone](../RE-005-i3912-seqmap-clones-2/)
1,835 against 441, the [metadata reader](../RE-008-i3916-indexed-node-metadata/)
248 against 305 and the owned-string error constructor 100 against 110.
The comparison covers this resolver. Predicate implementations, transitive
linkage, vtables and whole-ELF equivalence remain open. No gate change.
Can a shared JSON writer build also recover the complete serializer
at 0x50a3d90 and its recursive calls?
