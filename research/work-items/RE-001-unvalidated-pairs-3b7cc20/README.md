# RE-001 #3906 · What does the shared Unvalidated reader decode?

Foundation allocation, vendored-crates dependency, Linux x86-64 node #115.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline ac811f9160. Static only. Two SmallMap Content visitor
calls in [wave 5](../RE-001-node115-foundation-smallmap-content-wave5/records.json)
lead to two unregistered Serde sequence readers. Can one build reproduce
both, including their calls through the newtype shim at 0x469a930?

## Evidence

These are ELF VAs with exclusive ends. Calls are decoded from the
caller FDE starts 0x3780520 and 0x378cc00. Each callee consumes 32-byte
Content elements. End or tag 22 returns None. Tag 20 leads into a nested
sequence. Missing elements use invalid_length with 0 or 1 and the tuple
visitor, and leftover elements use ExpectedInSeq. The checked increment
references the Location at 0x6473fb8, serde/src/private/de.rs line 1575,
column 21. The local path prefix and length differ.

| Call | Reader | FDE | LSDA | Raw equal | Outside fields |
|---|---|---|---|---:|---:|
|0x37805f0|0x3b7cc20..0x3b7cf45|0x123e678|0x2f41d0|716/805|709/709|
|0x378ccd2|0x3b7ec30..0x3b7ef1f|0x123eaa8|0x2f4550|689/751|683/683|

The calls at 0x3b7cdfa and 0x3b7edf1 both reach 0x469a930.
Its 17 bytes reference the eleven bytes Unvalidated at 0x7db279
and tail jump to 0x3a9c250. Both paths there call 0x396ef80, which
dispatches integer tags 1 through 8 via 0x7a4bec. All eight signed
table offsets agree after placing the compiled section. The vtable
at 0x6472be8 points to 0x38db960. The compiled reference there is
PrimitiveVisitor for u64. This supports an unsigned 64-bit value under
the wrapper with serde_json::Error. The original type aliases and
wire format before Content buffering remain unresolved.

## Implementation and comparison

Independent MIT probe.rs specializes Vec deserialization to reach
SeqAccess without reconstructing the map. Three additional enum pair
instances share generic code and affect inlining. They receive no credit.
The two models wrap a String newtype and a doubly wrapped 20-byte array
in Unvalidated. Both use Unvalidated<u64> values. Plain u64 yields
808 and 753 bytes. Removing the key wrappers down to String and Address
keeps both root bodies identical but changes their key callees to 307 and
332 bytes. The selected models match both direct key callees, 344 and
237 bytes at 0x3a9c8b0 and 0x3a9d990. Their next calls still miss at
0x398c560 (307 vs 401) and 0x3a9ce00 (332 vs 323). Key names and exact
nesting remain hypotheses. Next test a byte visitor for the inner array.

[census.json](census.json) contains raw target bodies, object symbols,
edges, helper bytes, controls, CFI and LSDA. [bodies.bin](bodies.bin)
holds the complete two root STT_FUNC sections in table order. There
are 24 and 17 four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
All other bytes agree. The checker also places those fields against
fixed root destinations. It rejects truncation, extension, shifts,
one bit flipped at each byte and swapping key reader destinations.
Both 84-byte FDEs compare through the nested-rows CFI checker, allowing
placed pointers and trailing alignment nops. The 80 and 60 LSDA bytes
agree. It verifies four vtable layouts and method slots, selected GOT
RELATIVE addends and the unwind PLT import. Nine of eleven followed
helper bodies agree outside fields. Helper placements use observed
targets and the checked-in records pin the results. Other helper edges,
formatter bodies, full allocation and data closure, final linkage and
behavior remain open. Only the two distinct dependency readers are
registered. No helper or first-party credit and no gate change.

## Reproduce

From repository root on Linux x86-64 with fresh ignored directories.
[offline.log](offline.log) records versions, dependency inputs and results.
build.sh uses the wave 5 Cargo.lock for serde 1.0.229 and serde_json
1.0.154, then rustc 1.95.0 with 16 units, checked overflow and the
sampler's allocator ABI. The linker is true. No probe or captured
program runs.

```sh
mkdir -p work/i82
p=research/work-items/RE-001-unvalidated-pairs-3b7cc20
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" i82/fullA
bash "$p/build.sh" i82/fullB
python3 -B "$p/census.py" work/i82/fullA work/i82/fullB
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate, append --write to the census
command, then run python3 -B "$p/register.py" and make catalogue.
