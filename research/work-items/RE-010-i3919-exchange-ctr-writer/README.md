# RE-010 #3919 | How does Locus write ctr into a borrowed MessagePack sink?

Component exchange. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8601f561946621fd1df781ba9520b7454db3a17d. Static comparison only.

## Observations

ELF VAs, exclusive ends. The registered ABCI field helper at
0x2b70aa0..0x2b70afc uses the key ctr at 0x604fd6. Its named path calls
0x25e8750 at 0x2b70ac3. At 0x2b70adc it tail jumps into the separate
FDE 0x2c6de30..0x2c6e205. This packet covers that writer. The
[previous counter packet](../RE-010-i3919-exchange-counter-fields/README.md)
covers its ac child. Exchange ownership follows the Locus ctr record
and the [ExchangeCounters readers](../RE-010-alt-exchange-counters-epoch-const/README.md).
The two larger field helpers at 0x3d36b70 and 0x5679120 combine more
work in one function and are outside this comparison.

At 0x2c6de48 the writer starts reading the six words at offsets
0xc8 through 0xf0. It calls the default test on the base pointer at
0x2c6deb6 and reads the last word at +0xf8. Named mode at sink +0xb
selects the map header (call 0x2c6dee0), otherwise the array header
(0x2c6df1b). The eight two-byte keys are contiguous at 0x60cced..0x60ccfd.
The field order is tn, vn, tc, sc, to, so, ac, ad. In particular to
precedes so. Named writes use write_str before the value. The seven
scalar writes call write_uint. At 0x2c6e0fd the writer repeats the
default test on the leading 200 bytes and at 0x2c6e136 calls 0x2418800
for a non-default ac. The error exits are inside the comparison.

Each nonzero scalar contributes one to the header count. A default
ac and seven zero words give zero entries. An ad of one alone gives
one entry. A non-default clock in ac alone also gives one, regardless
of the number of nested children. All eight fields present give eight.
These boundaries follow from the compared branches. The predicate
0x26a1db0..0x26a1e87 includes the default clock vector at 0x456700.
The probe reproduces its 215 bytes after placing the one constant and
matches its unwind program. It is already registered as a copy.

## Reconstruction and controls

ctr.rs extends the earlier counter types with a derived writer. The
first four counters use a u64 newtype. The remaining three use u64.
This split reproduces compare-one and jne for the first four named
checks and compare-zero and je for the other three. Both shapes
implement the same bool test. This is a sufficient code generation
choice. Original type names, crate layout and inline attributes are
unknown. The all-u64 control differs at eight positions outside
relocations. Reversing the split differs at fourteen. Both controls
have the target extent and unwind program. See offline.log for offsets.

build.sh uses the Locus probe's locked dependency build and borrowed
rmp 0.8.15 configuration, then marks serialize_field and serialize_u64
inline(always) in a temporary rmp-serde 1.3.0 source copy. borrow.rs
requests monomorphizations without running the executable. Two clean
builds agree on the writers, helper hashes, frames and operand records.
bodies.bin is the unlinked STT_FUNC. census.json includes the FDE,
hashes, operands, helper extents and controls.

The sole 981-byte FDE matching outside relocations has 869 raw-equal
bytes and 869/869 equal outside 20 PLT32 calls and eight PC32 key
references. Each mask is four bytes with addend -4. replay.py checks
source symbols and key contents, target key bytes, callee starts and
all 981 bytes after assigning the observed destinations. It rejects
shifting each destination by one, flipping a bit at every byte of
the placed body, truncation and extension. The census verifier also
flips an unmasked byte in the unlinked body. CIE and CFA programs
match. No LSDA, indirect dispatch or vtable reference in this window.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools 0.33 and Capstone
5.0.7. Build flags in build.sh include eight codegen units, ThinLTO,
-O and checked overflow. No captured program execution.

```sh
p=research/work-items/RE-010-i3919-exchange-ctr-writer
d=$(mktemp -d work/ctr-writer.XXXXXX)
for n in a b; do bash "$p/build.sh" "$d/$n"; done
python3 -B "$p/replay.py" "$d/a" "$d/b" > "$d/replay"
cmp "$p/offline.log" "$d/replay"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2c6de30 --stop-address=0x2c6e205 artifacts/node/115/hl-node
```

Creation used --write then --register with the RE-008-alt-state-decoders
registrar followed by make catalogue.

## Remaining gaps

One new relocation-qualified exchange window. No raw-equal window
or acceptance gate claimed. The observed placements do not establish
an independent link. The two header helpers are 445 vs 713 bytes each,
write_str 507 vs 1,184, write_uint 837 vs 658, and ac 1,269 vs 1,215.
The previously compiled ac match used different inlining. Next try
isolating the ac type in a separate crate to keep its field boundaries
while retaining both predicate calls in this writer.
