# RE-007 #3916 · Clearinghouse scale tuple readers

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference d4035a43e3. Can the two decoders reached from
[Clearinghouse field 14](../RE-007-risk-clearinghouse-seq-read/)
be reproduced with the numeric calls, marker dispatch and cleanup intact?

## Evidence

- Change types include non-ui static analysis and a Rust comparison.
- Test results in [offline.log](offline.log) cover the baseline, two clean builds and 104 rejected corruptions.
- Proof of change in [records.json](records.json) includes per-copy differences, ELF relocations, target referents in relocation order, unwind rows, exception bytes and jump offsets.
- Runtime logs in [offline.log](offline.log) include the full target and object bytes. No captured program or probe executable runs.

All addresses are unrebased ELF VAs in `artifacts/node/115/hl-node`.
Each call below is decoded from its parent's FDE. The two ranges have
distinct caller edges, panic locations, switch bases and local callees.

| parent / call | complete FDE, end excluded | raw equal | equal outside RELA | marker / secondary table |
|---|---|---:|---:|---|
| 0x1beb080 / 0x1bebbe5 | 0x1932410..0x1932d5a | 2220/2378 | 2214/2214 | 0x4d85dc / 0x4d8960 |
| 0x3274e70 / 0x3275540 | 0x30546c0..0x305500a | 2215/2378 | 2214/2214 | 0x664188 / 0x66450c |

Both use the expectation `tuple struct UsdcNtlScaleSerde with 2 elements`.
At +0x69d they call 0x25e1e80 and 0x421b1a0 respectively. The 17-byte
wrappers pass the five bytes `Token` from 0x5f149e and 0x7c8235 and jump
to 0x17d0760 and 0x2f48380. This identifies the second field's newtype.
The same two GOT slots 0x64e2d18 and 0x64e2228 resolve through RELATIVE
entries to 0x33fbda0 and 0x3423120. The object calls any_num with the
tuple visitor and the f64 primitive visitor in those positions.

## Implementation and comparison

The independent [library](lib.rs) and [binary](main.rs) use the
[reader workspace](../RE-002-node115-elf-rmp-message-readers/) with
its Cargo.lock and unmodified vendored crates. Removing the library
entry point's inline(never) attribute produces 2376 bytes with direct
calls at +0xa4 and +0x66c. Keeping it out of line produces indirect
calls at +0xa4 and +0x66d. The build also emits a 2315-byte specialization
which fails the extent check. Only the unique full-size symbol is used.

Each comparison excludes exactly 16 PC32, 14 PLT32 and 11 GOTPCREL
four-byte fields from the unlinked compiler object. No opcode changes
or relaxation. Every destination is checked separately. All 225 marker
and 18 secondary table offsets per copy agree with object PC32 addends
after subtracting each entry's offset within its table. All land on
instruction starts. Each copy has 14 equal CFI rows and the same 52
exception bytes. Controls change every reference, the first and last
entry in each table, four unmasked bytes including both numeric call
opcodes, the extent, the relocation count and one addend per copy.

### Existing visitors used as controls

The [data-object investigation](../RE-002-node115-data-objects/README.md)
flagged a VaultOwnership string in the earlier build of 0x1828850 and
0x2fae740. Both are 219-byte visit_seq specializations for a byte-slice
iterator. The new object reproduces 184 raw bytes and 183/183 outside
nine relocation fields for each. For missing elements zero and one,
each visitor shares its parent's descriptor, Expected vtable and
invalid_length target. The object descriptor pointer now selects the
exact 46-byte tuple expectation above. The successful byte path converts
the first byte to a double and copies the second reader's qword to
output +16. The vtables at 0x641ce90 and 0x64624d0 match the object's
first 24 bytes and both fourth slots resolve to 0x5c4f180. The method
body remains unverified. Neither visitor is registered again.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0 (LLVM 22.1.2):

```sh
p=research/work-items/RE-007-risk-usdc-scale-decoder
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --baseline
python3 -B "$p/register.py"
make verify catalogue-check
```

The verifier copies the two manifests and lock to temporary directories
under work/, resolves the same path dependencies and replaces the two
probe sources. The exact locked offline invocation appears in the log.
The release profile uses ThinLTO, 16 codegen units, optimization level
3 and checked overflow. Initial export adds `--write`, then registration
and `make catalogue` regenerate coverage.

## Limits

Two relocation-qualified dependency FDEs, one shared compiled body,
zero raw-equal bodies and zero unmatched selected FDEs. No first-party
credit or gate change. The probe infers a tuple of f64 and Token using
u64 storage. The outer Fields, Payload and Rate types exercise the
reader layout only. This does not establish the private source types,
conversion policy, exact compilation graph, complete helpers, vtable
contents, linked placement, encoded CFI or whole-ELF identity. The
seven panic references agree on file suffix, line and column. Absolute
source paths differ. Next trace 0x25e1e00, the second reader on the
byte path, and check how its accepted inputs relate to the full
MessagePack newtype path.
