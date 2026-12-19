# RE-005 #3912 · Order grouping in compact JSON at 0x5074c60

Action-wire, Linux x86-64 node #115. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rust and dependency reference 2911f2cf6a with the static comparison
routines from RE-005-json-fields-506f7b0. Which values does the
OrderAction map entry write, and which helper targets can we verify?

## Evidence

All addresses are ELF VAs with exclusive ends. The OrderAction writer
[0x5933d00, 0x5933e61) passes rbx+0x50 in rcx at 0x5933d96 and loads
the eight bytes of grouping at 0x459190. The direct call at 0x5933da9
reaches [0x5074c60, 0x50750c7). The entry escapes the key, reads two
dwords from offsets 0 and 4 at +0x8a and +0x8d and stores a colon.
At +0xb5 it loads 0x919c98. The next three instructions sign-extend
an indexed dword, add the table base and jump there.

| Tag | Destination relative to entry | Text VA | Inferred JSON value |
|---:|---:|---:|---|
| 0 | +197 | 0x91b3df | `"na"` |
| 1 | +500 | 0x91b3e1 | `"normalTpsl"` |
| 2 | +242 | 0x91b3eb | `"positionTpsl"` |
| 3 | +287 | 0x91b3f7 | `{"p":n}` with n an unsigned 32-bit integer |

[The raw record](census.json) retains the switch bytes and jump
offsets. The compiler table has four PC32 records against the field
section. The replay compares every destination, including the
nonmonotonic order, and checks instruction boundaries. Tags 0 through
2 share the escape call at +0x21f. Tag 3 opens an object, quotes the
one-byte key and calls the itoa u32 writer at +0x1a0 with the second
dword. The branch at +0x1b8 reserves space when remaining capacity
is too small. At +0x1c1 a zero length skips memcpy. The closing brace
at +0x1ed and closing quote at +0x235 share the length increment at
+0x23a. No out-of-range tag check appears before the switch. The
projection is limited to valid Rust enum values.

## Implementation and comparison

[The probe](probe.rs) independently spells the unit and newtype
variants. [The compact field method](field.rs) copies the group after
writing the key and reborrows the output vector after the colon.
A fresh stateless formatter is appropriate only for this compact
vector specialization. The [build](build.sh) uses a scratch copy of
serde_json, the vector adapter from RE-005-compact-operation-50c5a90
and the RE-010-alt-action-serializers harness. It keeps the escape
operation outlined and uses the formatter for opening and closing
quotes. These are build hypotheses. The actual source types and
partition remain unknown.

Two clean builds yield the same [unlinked Rust text](bodies.bin) and
records. One complete STT_FUNC matches the full FDE outside 27 four-byte
relocations, 1,037 of 1,127 raw bytes and 1,019 of 1,019 fixed bytes.
There is no whole raw match. Only the compiler's PC32, PLT32 and GOTPCREL
fields with addend -4 are masked. Sixteen CFI rows agree, with no LSDA
on either side. [The log](offline.log) includes the 1,116-byte negative
control, which directly extends the vector for each quote. One flipped
bit at each position in the body and switch and both one-byte length
changes are rejected. A changed displacement fails the destination check.

All immediate local functions match outside their own relocation fields.
The 552-byte escape helper at 0x50a3510 reaches the 256-byte escape
table at 0x946dcc and the 16 hex digits at 0x946ecc via relative
relocations. The 321-byte decimal writer at 0x50fbec0 uses the 200-byte
digit-pair table at 0x91b2fc. The replay verifies the table bytes, panic
locations in ser.rs and lib.rs (path prefixes differ), the memcpy import,
14 calls to 0x5963a10, the panic slot and 21 references in the four
immediate helper bodies. Downstream allocator and panic bodies, memcpy
implementation, helper unwind and final placement remain open. No
vtable operand was observed. Count only the single map entry under
action-wire / vendored-crates. No helper, twin, first-party or gate
credit. Next compare the pretty liquidator map collector at 0x5048ea0.

## Reproduce

Run from the repository root on Linux x86-64 with fresh paths. Static
only, no probe or captured executable is run. rustc 1.95.0 (59807616e,
LLVM 22.1.2), Cargo release opt-level 3, overflow checks, ThinLTO,
four driver units, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
binutils 2.42. The harness Cargo.lock SHA-256 is
`f544f36cb371c342d7497e5b2fc60853ed57ab357efdc737bf1ca45dafdffd87`.

```bash
g=research/work-items/RE-005-order-grouping-5074c60
(cd "$g" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5074c60 --stop-address=0x50750c7 artifacts/node/115/hl-node
for run in first repeat control; do bash "$g/build.sh" work/group81$run "$run"; done
python3 -B "$g/census.py" work/group81{first,repeat,control} >work/group81.log
diff -u "$g/offline.log" work/group81.log
python3 -B tools/byte_window_overlaps.py
```

Use --write for the comparison outputs and --register for the
fp-action-wire shard via register_census_delta and byte_windows_io.
Follow with make catalogue and make verify catalogue-check.
