# RE-002 #3929 / #11363 · Decimal divisor arrays in the node ELF

RR04, assets and shared consumers including info-api and risk. Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `a8951b7625`. Static evidence only.

## Bounded result

The [data-object audit](../RE-002-node115-data-objects/README.md)
splits ten arrays into 200 bytes of powers and 1,848 bytes of unreferenced
binary data each, with zero compiled equality across those 20 records.
All **20,480 bytes** match two Rust sources. The ten tails explain **18,480
bytes** of the audit's no-reference class. These are ten physical copies
of one 2,048-byte value. The audit files and registry remain unchanged.
This comparison overlaps earlier individual scale evidence including
[perp size](../RE-004-node115-assets-meta-deployer-qtys/perp-size/README.md)
and [spot selectors](../RE-012-info-spot-selector-115/README.md).
It joins all copies to their users without assigning exclusive ownership.

The array starts at 1.0. Each next value is the previous binary64 multiplied
by ten, rounded again. Rounding the exact integer power only once agrees
through 24, then disagrees at 195 of 256 indices. At 25 the target ends
in hex 290 and the once-rounded value in 291. This explains why a
comparison against exact powers can stop at 200 bytes.

## Observations

ELF VAs throughout. Subtract 0x1000 for .text file offsets and 0x2000
for .data.rel.ro and .got. Here .rodata VAs equal file offsets.
The columns count RIP-relative LEAs by the computation of the qword
index on a path to a read. Labels denote byte offsets on respective
bases. The two subtraction operands can use different rows.

| Array start | +0x1d | +0x48 | +0x49 | +0x49 minus +0x48 | 6 minus byte |
|---|---:|---:|---:|---:|---:|
| 0x5ed748 | 0 | 0 | 0 | 16 | 19 |
| 0x5f1880 | 1 | 0 | 0 | 0 | 0 |
| 0x60d448 | 8 | 10 | 0 | 0 | 0 |
| 0x6426a0 | 3 | 0 | 0 | 0 | 0 |
| 0x643528 | 0 | 0 | 0 | 1 | 1 |
| 0x7bb520 | 0 | 0 | 0 | 3 | 16 |
| 0x7c8b68 | 6 | 0 | 0 | 0 | 0 |
| 0x7cab68 | 0 | 0 | 93 | 0 | 0 |
| 0x91b7c0 | 8 | 11 | 0 | 25 | 27 |
| 0x91ea50 | 3 | 0 | 0 | 0 | 0 |
| Total | 29 | 21 | 93 | 45 | 63 |

The full .text scan selects seven-byte REX.W RIP LEAs to those starts.
Each hit must decode at an instruction boundary from its FDE start.
Forward search follows direct edges inside the FDE, stopping at calls
and writes to the base register. Backward search requires a unique
reaching write to the index register on the decoded predecessor graph.
188 use scale eight and zero-extension from a byte. The other 63 shift
a difference left by three. 60 of those byte loads have displacement
0x1d and three have zero displacement. The 251 witnesses span 154 FDEs
and **250 distinct read instructions**. At 0x5960e91 and 0x5961004 the
initial and reloaded R9 both reach 0x5961066. At 0x4488c8e the correct
index definition is 0x4488c07, reached through the jump at 0x4488c50.
The intervening negation at 0x4488c5d belongs to a different branch.

These are structural paths. Indirect predecessors, alternative uses of
the base, other reference encodings, branch feasibility and which indices
occur with valid metadata remain open. In particular the price paths
using six minus decimals need only the first seven entries. A full
array match does not show that every element is read.

## Implementation and comparison

`units.rs` is a Rust layout probe using inferred vector rows and fields,
with the earlier [asset logic](../RE-004-node115-stream-e1-thinlto-logic-and-debug-byte-matches/README.md)
as reference. The independent integrated check reads the entire
DECIMAL_DIVISORS symbol from a release build of src/node115-assets.
Both objects give SHA-256
`c52e69e38a80111925c9dceceeb51ea0820b66a8619b1dc946a63449dbd70e09`.
No masks in the arrays. The scan finds exactly ten occurrences in the ELF.

Every equal-length target FDE is tested against each of the six probe
functions. These are already registered code ranges. For each row below,
all target references to the table agree with that row's destination.

| Probe | Target FDE start | Array |
|---|---|---|
| two_perp, two_spot | 0x22f5c80, 0x22f5de0 | 0x5ed748 |
| two_perp, two_spot | 0x50e9be0, 0x50e9d40 | 0x91b7c0 |
| one_spot, one_perp | 0x50be9e0, 0x50bea90 | 0x91b7c0 |
| perp_size | 0x50beb30 | 0x91b7c0 |
| spot_size | 0x269d6a0 | 0x60d448 |
| spot_size | 0x50bebc0, 0x57cdae0 | 0x91b7c0 |

Size conversions skip metadata on zero. Single prices still validate it.
Pair prices skip zero independently, using the selector at context +0x110.
The spot pair selects token bytes +0x49 and +0x48 at stride 344. The
perp path splits the selector by 10,000 and checks the namespace at +0x50
and row count at +0x10 before using byte +29 at stride 32. The price
guard rejects seven. These names are inferred. The other seven arrays
have read witnesses and exact data matches only.

| Group | Target FDEs | Unlinked shapes | Raw equal bytes | Equal outside fields | Total |
|---|---:|---:|---:|---:|---:|
| assets | 10 | 6 | 1941 | 1935 | 2279 |
| rustc core | 6 | 6 | 395 | 395 | 439 |

Zero whole bodies raw equal, 16 relocation-qualified. Masks are exactly
97 four-byte fields from object PC32 and GOTPCREL relocations, addend
−4. No placement. The unwind comparison checks parsed FDEs and CIEs.
Only the three spot_size matches have four extra trailing zero CFA
padding bytes in the object. Six other literal ranges total 363 bytes.
The 14 array operands use three different copies. Redirecting any to
a different copy passes the masked body and contents checks but fails
the expected destination check. The other controls flip the first body
byte, shorten the extent, shift the array by eight and corrupt bytes
0, 199, 200 and 2047 in memory.

Five distinct Location records resolve through RELATIVE slots to
l1/src/spot_meta.rs and l1/src/perp_meta.rs. Their file, line and
column differ from units.rs and are retained as mismatches. The GOT
edges reach three corresponding sysroot panic helpers at 0x1680c10,
0x1680cbf and 0x1681e40. The check follows their panic, panic_fmt and
integer Display edges. The next calls through 0x64dfa00 and 0x64e1f30
stop at the observed destinations 0x167e9d0 and 0x5c826c0.
Helper internals beyond these edges, the other callers, actual source
graph, table placement, section ordering and whole ELF identity remain
open. No new window or gate credit. Next compare the two different
price and size operands in the filtered position builder at 0x2c7fd80.

## Replay

From the repo root with Linux x86-64, rustc and Cargo 1.95.0
(59807616e), GNU ar 2.42, Python 3.12.3 and Capstone 5.0.7.
The script builds offline with the assets lock, four jobs, and
compiles the probe directly with overflow checks. No target execution.
Two separate output roots produced identical logs.

```sh
p=research/work-items/RE-002-i3929-elf-decimal-tables
for i in A B; do
    bash "$p/build.sh" "work/i15tables$i"
    python3 -B "$p/check.py" "work/i15tables$i" > "work/i15tables$i.log"
    cmp "$p/offline.log" "work/i15tables$i.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

In `offline.log`, use rows give FDE bounds, LEA address and bytes,
array VA, read VA, mnemonic and bytes, index class, producer addresses
with bytes, then traversed branches. Body rows give name, VA, FDE VA,
length, raw and non-field equality, then object and node hashes.
Field rows give the FDE start, offset, kind, addend, raw displacement,
destination and object symbol. The manifest binds the log and probe.
