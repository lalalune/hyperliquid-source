# RE-001 #3906 foundation — Which wrapped strings does 0x3726020 read?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dd2f2e06a8. Static analysis and Rust object comparison.
Coordinates are ELF virtual addresses. Register only the foundation
map visitor [0x3726020, 0x37263fc), FDE 0x1202448.

## Evidence

The call at 0x327e495 inside 0x327e360 reaches a MessagePack map
visitor. Its hint cap at 0x372603f is 0x5555, floor(1 MiB / 48).
Zero skips allocation at 0x3726053. Both newtype reads use
Unvalidated at 0x7db279. Failure branches at 0x3726118 and 0x3726158
reach different cleanup paths. Conversion at 0x3726204 calls 0x3cb4390.
The duplicate branch at 0x3726220 goes to the duplicate key text load
at 0x3726377. The text lives at 0x79dce8.

The two reader objects have identical unlinked text. Each first
passes EDX = 1 to the same StringVisitor at 0x3220210. Distinct
jump tables and extension handlers distinguish them. Each handler
loads a different length-delimited diagnostic before invalid_length.
The model follows the descriptor pointers and the object data
relocations. Both tables have 18 checked relative entries.

| Role | Call site → reader | Table | Extension | Descriptor → string | Text |
|---|---|---|---|---|---|
| Key | 0x372610a → 0x2f65080 | 0x64d200 | 0x421ab40 | 0x6483c08 → 0x7c82e8 | tuple struct PerpCoin with 1 element |
| Value | 0x372614a → 0x2f52ce0 | 0x649b54 | 0x421e8c0 | 0x6483b58 → 0x7c81b5 | tuple struct DecimalString with 1 element |

These paths support Unvalidated<PerpCoin> to Unvalidated<DecimalString>,
with String inside both. A pair of wrapped bare strings also matched
the visitor in exploration, but used just one reader symbol. The
shared key path also refines the String layout observation in
RE-001-node115-foundation-unvalidated-integer-rows. The enclosing
action and any later checks on decimal values remain unresolved.

## Implementation and comparison

main.rs and rows.rs adapt the MIT integer rows probe with distinct
derived newtypes. With a standalone String reader, both 697-byte
wrapper readers agree 678 raw and 677/677 outside fields. Without
that consumer both measure 692, missing the five-byte EDX argument
setup. The outer map alone still qualifies. Swapping the two targets
in the map passes masking and fails destination checks.

One complete STT_FUNC, 905/988 bytes equal raw and 904/904 outside
21 actual four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
Zero fully raw, one relocation-qualified, zero unmatched among the
registered cases. Single low-bit changes at every offset, one-byte
shift, extension and truncation fail. The JSON time checker verifies
CFI excluding the personality pointer, CIE reference, initial PC
and LSDA address, with the associated records, personality slot and
28-byte LSDA checked separately.

census.json records fields, hashes, differences, destinations and
separate helper comparisons. bodies.bin is compiler output for the
map alone. Both 272-byte extension paths agree 248 raw and 248/248
outside fields. The shared string reader agrees 1735/1860 raw and
1728/1728 outside fields. Its PC32 at +0xc5 has addend 896, the one
exception to -4 among the compared helpers. The two wrapper readers
are already action-wire entries and the shared string reader has
dependency credit. No helper, twin or gate credit here.

Both extension paths use the short-buffer record and vtable
0x6483b20. The table header, method slot offset and target method
0x5c4f180 are checked. The method body, recursive bindings, helper
unwind, allocator and linked data remain open. Next isolate the
475 vs 473 byte conversion at 0x3cb4390.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), binutils 2.42, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. Use two empty directories. build.sh uses the
offline locked stream probe, release ThinLTO, overflow checks, v0
symbols and 16 codegen units. No candidate or capture executes.

```sh
p=research/work-items/RE-001-foundation-coin-decimal-3726020
bash "$p/build.sh" work/coin20a
bash "$p/build.sh" work/coin20b
python3 -B "$p/check.py" work/coin20a work/coin20b >work/coin20.log
cmp "$p/offline.log" work/coin20.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Use --reuse on build.sh for existing stream builds, --write on
check.py for generation and --register in place of --verify for
initial registration.
