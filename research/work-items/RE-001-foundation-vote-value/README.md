# RE-001 #3906 · What does the 128-byte vote value release?

Foundation allocation, rust-core dependency. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c6aea93ba7. Static ELF comparison only.

## Evidence

The [previous vote maps probe](../RE-001-node115-alt-vote-maps/) recovered
the row size but missed the destructor at 0x1c5e710. The [row cleanup
study](../RE-001-foundation-vote-children/) locates the value at +176.
The verifier checks both edges in the 0x1c56860..0x1c568b3 FDE again,
the tail jump at 0x1c56895 and exception call at 0x1c568a0.

These are ELF virtual addresses with exclusive ends. Subtract 0x1000
for file offsets in .text. All rows have their own #115 FDE.
Only the first row enters this packet's registry delta. All seven
callee rows were already covered and serve as witnesses.

| Range | Compiled role | Raw bytes equal | Outside relocations | LSDA bytes |
|---|---|---|---|---|
| 0x1c5e710..0x1c5e866 | record drop | 295/342 | 290/290 | 52 |
| 0x1c5e4a0..0x1c5e4c7 | second map cleanup | 32/39 | 31/31 | absent |
| 0x24af0b0..0x24af164 | slice of 40-byte rows | 153/180 | 152/152 | 36 |
| 0x24aeae0..0x24aeb4c | one 40-byte row | 89/108 | 88/88 | 16 |
| 0x24fd080..0x24fd186 | deque of 64-byte pairs | 226/262 | 226/226 | 48 |
| 0x24b3340..0x24b33a4 | deque drop guard | 84/100 | 84/84 | 24 |
| 0x24ae390..0x24ae42e | one 64-byte pair | 130/158 | 130/130 | 32 |
| 0x24aa710..0x24aa73b | second set cleanup | 35/43 | 35/35 | absent |

At 0x1c5e729 the nonempty leading allocation is freed without scaling.
The capacity at +24 is negated at 0x1c5e736. Overflow selects a tree
at +32. Otherwise the code splits the ring at its wrap point and calls
0x24af0b0 twice, including the zero-length case. If the first slice
throws, 0x1c5e81f releases the second. Both paths reload capacity and
release capacity times 40 bytes. At +72 another high-bit-only sentinel
selects a tree. Otherwise the code scales capacity by 32 before a
tail free. The landing pad calls 0x1c5e4a0 with the +72 field.

The slice loop at 0x24af0d9 steps by 40. Its elements contain another
hybrid map with a 64-byte row. The normal deque path at 0x24af0f0 and
the exceptional element drop at 0x24aeb01 share 0x24fd080. That
function and its guard call the same pair destructor. The pair has
two maps whose deque element stride is 20.

## Implementation and comparison

[value.rs](value.rs) instantiates the repository's node115-base L1Map.
String, unit keys, 20-byte addresses, integer values and the two inert
word arrays are layout representatives. The drop paths do not establish
original type names, non-dropping fields, governance semantics or ownership
of the caller. Compile-time assertions enforce the record offsets and sizes.

The two separate builds agree on all inspected objects. With six codegen
units and ThinLTO import-instr-limit=65, CGU 4 emits the record and second
map cleanup and CGU 2 emits the six nested helpers. With five units the
record is 332 bytes. At +0xab it loads and negates the second capacity
where #115 materializes the sentinel and compares. The control's full
bytes are in [offline.log](offline.log). The original build options remain
unknown.

[census.json](census.json) gives every field and symbol. Only four-byte
PLT32 and GOTPCREL fields with addend -4 are excluded. The comparator
checks all 49 destinations, including the exact symbols across CGUs,
the RELATIVE sized free and panic slots and the _Unwind_Resume PLT entry.
The FDE instruction streams and all six LSDA sections match byte for byte.
Repointing the exceptional second map call to 0x24aa710 passes masked
equality but fails the destination check. All 9,856 single-bit flips,
one-byte shifts and length changes by one fail across the eight bodies.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33 and rustc 1.95.0 with LLVM
22.1.2. Run from the repository root with the locked RE-008 vote tracker
dependencies cached. Only tikv-jemallocator and its prerequisites are built
with Cargo. No captured or probe executable runs.

```sh
d=research/work-items/RE-001-foundation-vote-value
bash "$d/build.sh" work/ra10 work/rb10
python3 -B "$d/census.py" work/ra10 work/rb10 >work/replay-v11.log
cmp "$d/offline.log" work/replay-v11.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1c5e710 --stop-address=0x1c5e866 artifacts/node/115/hl-node
objdump -drC -Mintel work/ra10/value5/testmaps.testmaps.*-cgu.4.rcgu.o
```

Use two distinct output directories. Append `--write` to the Python command
to regenerate the JSON and compiled body pack. On a base without this row
run `python3 -B "$d/register.py"` and `make catalogue`.

## Results and limitations

Eight relocation-qualified FDEs including witnesses, zero raw-equal,
1,044/1,232 raw bytes and 1,036/1,036 outside relocations. The four
downstream tree drops in CGU 1 remain unmatched. At 0x2478840 and
0x247cd40 the build gives 194 and 359 bytes against 206 and 201.
At 0x2474d20 and 0x24726c0 the lengths agree at 845 but 14 of 821
non-relocation bytes differ in each. No vtable edge observed in these
eight FDEs. No CIE, personality, full linked data, component identity
or whole-node claim. No gate change. Next test whether importing
the tree iterator guards separately reproduces the 206-byte tree drop.
