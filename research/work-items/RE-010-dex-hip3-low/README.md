# RE-010 #3920 · Resolve the 2,230-byte MainOrHip3 visitor and its schema reader

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static comparison only. One first-party
reader and one serde_core dependency. No gate request.

## Reproduce

Use Linux x86-64, Python 3 with pyelftools 0.33 and rustc 1.95.0.
From the repository root with the batch 10 locked inputs available run

~~~sh
p=research/work-items/RE-010-dex-hip3-low
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-hip3-low.log
cmp "$p/offline.log" work/dex-hip3-low.log
~~~

The [driver](census.py) uses the existing MIT [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/)
at 64667fec4e, tree 57e91ce9b22f80b660fb485142bc06f693b09b9b.
Source, lock and graph are unchanged. See its l/src/dex.rs and the
[high visitor](../RE-010-dex-hip3-visitor/) for the type assumptions,
allocator-api2 stand-in and TLS comparator. The only change against
that build is the Cargo override
`--config profile.release.package.alt_state_decode.codegen-units=16`.
Use checked release overflow, ThinLTO, save-temps, v0 symbols,
-import-instr-limit=70 and the same serde_core and hashbrown path remaps.
Cargo runs offline and locked, with five jobs. No captured executable
or probe runs. The first run used --write. The default builds in a new
temporary directory under work/ and checks [both unlinked bodies](bodies.bin)
and [complete comparison output](census.json). See [offline.log](offline.log).

## Evidence

The [scope attribution](../RE-007-node115-dex-registry-scope-split/)
identified the 0x1c31270 caller. At +5308 the compiled parent calls the
derived visit_seq symbol for the Hip3 variant over copied bytes. The
corresponding site at 0x1c3272c is `e8 3f 2e c3 ff`. Its destination
is the start of FDE 0x1089204, with CIE 0x103d604 and LSDA 0x1a5eb4.
The 64-unit control builds 2,202 bytes at this symbol, matching the
other visitor at 0x48398b0. Sixteen units give the distinct 2,230-byte
body. Both sites pass the six-element Hip3 variant description.

| Interval, exclusive end | STT_FUNC | Raw | Outside fields |
|---|---|---:|---:|
| 0x1865570..0x1865e26 | MainOrHip3 Hip3 visit_seq | 2052/2230 | 2043/2043 |
| 0x2b86f90..0x2b8701e | Box of Hip3Schema, deserialize U8Deserializer | 123/142 | 122/122 |

The field at +345 points directly to the boxed schema monomorph. In
the high visitor the corresponding call goes through next_element_seed
at 0x4e17580. That helper's 36 differing bytes remain unresolved.
The low build instead compares the full error producer. Its vtable
at 0x644bc58 has size zero, alignment one and method +24 at 0x2c7d4b0
passing the 17 bytes `struct Hip3Schema`. Its other references are
the Unexpected formatter via 0x64dfed0, the display shim at 0x2d49fb0,
the 30-byte invalid-type format at 0x44f07a and the custom error call
at 0x18be120. FDE 0xd7f4dc covers all 142 bytes without an LSDA.
The U8Deserializer path cannot supply a schema record from one scalar.
This result does not cover successful nested decoding of the full map.

## Implementation and controls

Only the 46 and five recorded four-byte RELA fields are masked, plus
three verified bytes for the first body's GOTTPOFF relaxation. At
+861 `48 8b 1d 00 00 00 00` becomes `48 c7 c3 b0 fb ff ff`. The same
RandomState KEYS symbol and -1104 offset recur twice in the 60-byte
accessor at 0x1879450, reached through 0x641ce88. The initializer
is 0x26a0430. Placement checks replay the recorded destinations and
addends, including +12 for the second half of the empty table. These
are target-derived placements. Checks reject an opcode change and
omission of each field. A changed schema call or TLS immediate passes
the mask but fails the recorded placement.

Both root bodies, 12 other direct Rust callees of the visitor, the
Expected method and LocalKey accessor, and four schema formatting and
error targets qualify with CFI and LSDA checks. The helper comparisons
do not earn new credit. Cross-build source names are inferred. The
allocator, panic runtime, unwind imports, transitive placement and the
original build settings remain open. Next isolate block ordering in
the parent at 0x1c31270. It still differs at 1,893 unmasked bytes even
though both extents are 12,322 bytes.
