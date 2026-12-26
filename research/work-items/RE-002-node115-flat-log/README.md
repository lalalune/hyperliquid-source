# RE-002 #11389 · Flattened compact JSON log writer at 0x50b4120

Foundation, dependency `vendored-crates`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Static comparison with
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

[main.rs](main.rs) reproduces the complete 283-byte FDE at
`0x50b4120..0x50b423b` with a borrowed log proxy. The Rust object
and node agree on 245 raw bytes and all 243 bytes outside ten
four-byte RELA fields. Unwind data agrees. Only this unlinked writer
receives credit.

## Why a proxy with two references?

[The vendored log serializer](../../../src/node115-db/vendor/alloy-primitives-1.7.3/src/log/serde.rs)
uses a borrowed address and a flattened borrowed data object for
human-readable serializers. It provides a source analogue. The node's
precise crate version and original type names remain unknown.

* The 695-byte array writer at `0x5084680` constructs a pair of pointers
  for each call. At `0x5084770` the pair points to the first record's
  base plus 56 and to its base. At `0x50847d5` the pair points to
  the address and 56 bytes before it. The loop advances 80 bytes.
* The measured writer opens a map. It passes the first reference to
  `0x5083220`, where the seven-byte key at `0x91b3d8` is `address`.
  It passes the second reference to `0x5074410` with key `topics`.
  The shift by five at `0x50744fa` gives a 32-byte topic stride.
* The remaining entry uses `data` with the second reference plus 24.
  The helper at `0x507a4c0` loads a pointer and length at offsets
  8 and 16, calls `0x50b46e0` and clears EAX at `0x507a576`.
  The caller checks the first two writer results and proceeds straight
  to closing the map after the third call.

The model represents a 56-byte data object as a topic vector and a
32-byte byte buffer. The extra word stands in for unknown storage.
A 20-byte address and alignment account for the rest of the record.
The specialized data helper expects writing a hex string to an in-memory
byte vector to succeed. Propagating a third generic error instead yielded
a 288-byte caller with a further test and branch. The model explains
the caller's control flow. It leaves the callee's full behavior open.

## Relocations and scope

[records.json](records.json) records offsets, widths, ELF kinds, addends,
symbol fragments and node destinations. The verifier uses an independent
RIP-relative calculation for each reference and checks the source
object's relocation kinds and addends. The two reserve calls must share
one object symbol. Both panic locations describe serde_json src/ser.rs
line 678, column 42 with different file prefixes.

| Offsets | Kind | Destination |
| --- | --- | --- |
| 61, 93, 125 | PLT32 | 0x5083220, 0x5074410, 0x507a4c0 |
| 77, 109 | PC32 | topics at 0x93e634, data at 0x45a158 |
| 212, 273 | PLT32 | reserve at 0x5963a10 |
| 231, 238 | PC32 | panic text at 0x91c251, Location at 0x64a1ed0 |
| 249 | GOTPCREL | slot 0x64df730 resolves to panic at 0x1680e60 |

The helper lengths in [offline.log](offline.log) bound the claim.
The three field routines measure 20, 514 and 92 bytes locally versus
356, 648 and 392 bytes on node. The reserve lengths agree at 142 bytes.
All helpers and the array writer are excluded. Final placement,
transitive identity and runtime behavior remain unverified. A useful
next step is to compare the address writer's inlining with its 356-byte
instance.

## Reproduction

Use Python with repository comparison dependencies, Rust 1.95.0 and
the x86_64-unknown-linux-gnu standard library. From repository root run

```sh
p=research/work-items/RE-002-node115-flat-log
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_flat_log_115.py
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The rebuild uses the lockfile and unmodified repository dependencies
offline, including serde_core 1.0.229 and serde_json 1.0.154. It uses
opt-level 3, checked overflow, four codegen units and /usr/bin/true
as a no-op linker. The extra reserve instantiations influence inlining.
No probe binary or node is executed.

Two clean builds reproduce the complete entry. Substituting `value`
for `data` changes the length immediate. Substituting `events` for
`topics` keeps the code identical and fails the literal check. The
replay flips one bit in each of the 243 fixed bytes individually and
changes each of ten displacements. Every altered case fails.
