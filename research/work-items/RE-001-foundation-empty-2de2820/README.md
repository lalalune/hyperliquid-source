# RE-001 #3906 foundation — empty-key reader 0x2d6b250 and result drop 0x2de2820

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 6b6b0126a8. Two complete relocation-qualified windows,
2,003 bytes, 1,841 raw equal. The foundation reader contributes 1,852
bytes (1,713 raw equal). The 151-byte cleanup is rust-core (128 raw).
No helper or gate credit.

## Question and observations

Why does the ring arm of this JSON result drop skip the allocation
release? The complete .text FDE 0x11a9644 covers ELF VAs
[0x2de2820,0x2de28b7). Four calls in the reader at 0x2d6b250
decode at 0x2d6b94c, 0x2d6b95b, 0x2d6b96a and 0x2d6b979.
The reader is an open instance in RE-001-node115-foundation-small-map-json-wave4.
The residual ledger s3 lists the reader under foundation and the
cleanup under rust-core.

At +0x11 word zero is compared to MIN+1, the error case. Otherwise
the negation overflows only for MIN. On overflow +0x1b adds eight
and +0x26 jumps to 0x24752b0. Every other word goes directly to
the return at +0x54. The error branch at +0x2b loads a pointer at
+8. Its tag 1 selects the call at +0x60 on the inner field at +8.
Tag zero tests the length at +16 before a conditional free. The
final free on the normal and exceptional paths takes size 40.

## Reader and key evidence

The .text FDE 0x119ebe4 covers [0x2d6b250,0x2d6b98c). The two E8
calls at 0x1eed600 and 0x1eed973 decode from 0x1eed360. On the array
path, +0xef calls 0x1dd3ca0, which reaches 0x2831760 at +0x101.
The object path tests for a next key through 0x1db9350 at +0x1eb
and calls the same enum decoder at +0x251. The empty paths write a
zero capacity and pointer 1 at +0x276 and +0x329. The four cleanup
calls above all reach the same drop and their compiled referents have
the same bytes as the unit-pair control below.

An enum with no variants explains the lack of a successful nonempty
path. never.rs rejects every identifier. With 16 units the reader
has 1,700/1,700 equal bytes outside 38 fields. Both Never/() and
Never/Never give the same text. Reversing the first pair gives
1,751 bytes. The name of the key and the value type remain unknown.
The NoVoter model in RE-010-alt-trading-state-json-decoders provides
another empty-enum precedent. There is no claim of that caller type.

The RE-002-node115-elf-json-small-map matcher checks the 33 switch
destinations and vtable size, alignment and first method at 0x2772ff0.
The sequence helper (506 bytes) and enum decoder (285 bytes) also
match outside their fields. The latter calls 0x1e1f930 for a unit
variant and 0x1deb410 for an object. These checks do not establish
all helper bodies, their unwind records or the full vtable.
The 80 LSDA bytes agree for the reader. Every low-bit mutation
and both extent changes fail the reader comparison.

The five panic references compare filename, line and column, omitting
source directories. Four de.rs positions agree. The read.rs Location
at +0x695 is **597:9 in the object versus 570:9 at 0x64528a0**.
This is a data gap. The helper sizes in offline.log include two
unresolved 207-byte functions against 102 and 71 bytes (peek_error
and error). Neither destination identity nor serde_json source
revision follows from the text match.

## Drop comparison

The MIT probe selects Result<SmallMap<(), ()>, serde_json::Error>.
A zero-sized pair needs no ring allocation. A one-byte value makes
this cleanup 165 bytes. The compiled unit pair gives 127/127 equal
outside six RELA operands. Its tree destructor releases leaves of
size 16 and internal nodes of size 112, consistent with +0xa length
and +0x10 child array in the target. The nominal types remain open.
With a unit key instead of the empty enum, m_0 is 2056 bytes against
1852. This rejects the unit-key reader despite its identical cleanup.

The Rust objects contain two local symbols with the same mangled
name. The four relocations from m_0 select its own 151-byte copy.
The other unit has a 113-byte copy. The reference-mode build gives
`lea rdi,[rbx+8]` at +0x5c. The by-value control instead loads the
word there and calls a representation drop. It preserves length,
all six relocation offsets and every other text byte. The changed
opcode byte at +0x5d rejects it.

The reference reaches 0x2df7230, already registered separately.
Using the alignment-aware allocator reproduces all 189 bytes outside
its five operands (209 bytes total). It reads vtable size and alignment
on each cleanup path and calls the optional destructor indirectly.
Concrete vtables remain unknown. No duplicate registration.

The tree helper at 0x24752b0 is **unmatched**. Both bodies are 730
bytes. Outside the six operand fields there are 18 differing bytes,
in three reversed instruction pairs at +0x43, +0xf6 and +0x1ac.
See census.json for the bytes. No scheduling normalization or credit.
The next test is to vary the codegen unit that imports BTreeMap drop
and check whether all three pairs agree together.

## Reproduce

Run at repository root on Linux x86-64, with fresh directories.
Use Python with assertions enabled. The log includes tool versions,
binding checks, hashes and the failed controls. build.sh specializes
the wave4 harness and its Cargo.lock in the output directory, using
the same vendored dependencies, the map from RE-002-node115-elf-json-small-map
and the allocator from RE-001-foundation-entry-2dba5e0. Cargo runs
offline with rustc 1.95.0, four units for the drop and sixteen for the reader, ThinLTO and overflow
checks. Only compiler objects are read. The linker is true and no
node or probe is run.

```sh
p=research/work-items/RE-001-foundation-empty-2de2820
bash "$p/build.sh" work/z1 --features=drop_by_reference
bash "$p/build.sh" work/z2 --features=drop_by_reference
bash "$p/build.sh" work/z3
bash "$p/build.sh" work/z4 reader --features=drop_by_reference
bash "$p/build.sh" work/z5 reader --features=drop_by_reference
python3 -B "$p/census.py" work/z1 work/z2 work/z3 work/z4 work/z5 >work/z.log
cmp "$p/offline.log" work/z.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for r in 2d6b250:2d6b98c 2831760:283187d 2de2820:2de28b7 2d6b250:2d6b98c 24752b0:247558a 2df7230:2df7301; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

The comparator adapts RE-001-foundation-rows-2da83d0 and uses the
formatted-entry comparator through the composite-row packet.
Regeneration uses census.py --write, register.py --write and make
catalogue. Only the four-byte PC32, PLT32 and GOTPCREL operands with addend
-4 are masked. The decoded destinations, free slot and resume PLT
entry are checked. Each successful comparison rejects short and long
bodies and flipping the low bit at every byte, including operands.
LSDA bytes agree. The CIE comparison excludes the personality pointer
and the FDE comparison excludes link fields and zero CFI padding.
Link placement, recursive bindings and whole-ELF identity remain open.
