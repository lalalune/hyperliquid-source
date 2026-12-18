# RE-001 #3906 · Wide-key map construction at 0x3cb2940 and 0x3cbb8d0

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Can one key ordering explain both independently
bounded constructors and the insertion loops they actually call?

## Evidence

ELF virtual addresses, half-open ranges. [census.json](census.json)
records the ten incoming E8 call sites, the FDE, CIE and LSDA addresses,
symbols, raw hashes, relocation fields and helper checks. [bodies.bin](bodies.bin)
contains the two unmodified rustc STT_FUNC bodies in table order.
[offline.log](offline.log) records the two-build replay and synthetic tests.

| #115 .text FDE | Row stride | Raw bytes equal | Equal outside fields | Insertion callee |
|---|---:|---:|---:|---|
| [0x3cb2940,0x3cb2b45) | 104 | 487/517 | 485/485 | 0x4362b10 |
| [0x3cbb8d0,0x3cbbb19) | 136 | 538/585 | 533/533 | 0x43629a0 |

Both are relocation-qualified. None is raw-equal. The only exclusions
are the 21 four-byte R_X86_64_PLT32 and GOTPCREL displacements from
the compiled objects, addend -4. The replay checks each call opcode,
destination and GOT resolution, rejects an altered displacement for each
operand and flips every unmasked byte separately. It also rejects either
one-byte extent change. The FDE check skips the CIE delta, initial PC
and LSDA pointer. The rest of each record agrees, including CFI, and
the 28 and 56 LSDA bytes agree. The CIE and final linkage remain open.

The first constructor branches on lengths 2, 21 and 65 and calls
0x4362b10 at 0x3cb29f3 for each row after the first on the short path.
0x4362b21 through 0x4362b66 compare unsigned words at +0 and +8,
a byte at +56, a word at +16, then 32 bytes at +24 using memcmp.
The second loop calls 0x43629a0 at 0x3cbb98a. Both independently
compiled insert_tail bodies agree outside their fields (489/489 and
344/344 bytes). The imports are GLOB_DAT memcmp at 0x64dfb50 and, for
136-byte rows, memcpy at 0x64df508. Follow the actual constructor
relocations to distinguish the B-tree sort copies. Two cleanup bodies
at 0x3d037b0 and 0x3d05c70 also agree outside fields. No helper credit.

## Interpretation and limits

The model uses a 64-byte key. A tag precedes the third word in sort
priority despite following it in memory. Equality, the adjacent duplicate
test, and conversion to a deque through 64 rows or a B-tree above 64
are consistent with the bytes. The 136-byte row includes a nested map
stand-in. Payload types, source identifiers and wire order are unknown.

A single sort_by with no upstream constructor instantiation produced
516 and 584 bytes, with a direct long-sort call instead of the observed
GOT call. Separating the long sort into a shared generic helper and
using cold_path after the trivial case gave the recorded matches.
Without that branch hint this model produced 536 and 594 bytes.
These are code generation choices, not recovered source attributes.
In particular the 72-byte order_large stand-ins do not reproduce the
232/305-byte targets at 0x36e6c90 and 0x36e3880. The collect, deque
shrink and inner Vec drop extents also differ. See the per-edge hashes
and sizes. No equivalence claim for those callees, deeper cleanup,
data, vtables, whole ELF or behavior. Next compare the calls inside
both target long sorts against independent driftsort instantiations.

## Replay

From the repository root on Linux x86-64, rustc 1.95.0 (59807616e),
Python 3.12 and pyelftools. Reuses the MIT comparison harness and
vendored lock from RE-002-node115-elf-json-small-map at ed2bfce786
and the unwind check in RE-001-map-row-variants-3cbae00. Release,
16 codegen units, opt-level 3, overflow checks, ThinLTO. The driver
is never linked or run. The only executed Rust is a synthetic test
of ordering, offsets, duplicates and the 0/1/2, 20/21 and 64/65 cases.

```sh
p=research/work-items/RE-001-map-wide-order-3cb2940
bash "$p/build.sh" i12final1
bash "$p/build.sh" i12final2
python3 -B "$p/census.py" work/i12final1 work/i12final2
cat "$p/cases.rs" >>work/i12final1/model/pairs/src/lib.rs
cargo +1.95.0 test --offline --locked -j2 --manifest-path work/i12final1/model/Cargo.toml -p pairs --target-dir work/i12/tests
objdump -d -Mintel --start-address=0x43629a0 --stop-address=0x4362d01 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep -E '64dfb50|64df508'
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write with census.py to regenerate retained outputs. From a tree
with the packet staged, run `python3 -B "$p/register.py"` and
`make catalogue` to register the two constructors only. No gate change.
