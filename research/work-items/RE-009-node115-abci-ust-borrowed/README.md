# RE-009 #3923 · Borrowed Ust MessagePack rows

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `3ec973d625a1aced38545d4d46000651ed099323`.
All coordinates are ELF virtual addresses. End addresses are exclusive.
The question is how the borrowed row writers handle the one-byte true
marker when output space is exhausted. Only the Rust reconstruction and
test code ran. All observations of #115 come from static reads.

## Evidence

[verify_borrowed.py](verify_borrowed.py) follows the four `ust` key loads,
their three-byte writes, the collection offsets, the sequence loops
with 96-byte stride and the call passing the row at +8. It reuses the
[buffered packet's endpoint list](../RE-009-node115-abci-ust-fields/cases.py)
and rechecks those sites in #115. The first two rows were private callees
in the [ABCI inventory](../RE-009-node115-abci-function-inventory/inventory.tsv).
The last is a separate instantiation reached from the two upper state
writers. Its 1,306 bytes have distinct operand destinations.

| Collection call | Sequence | Call to borrowed row | Complete .text FDE |
| --- | --- | --- | --- |
| 0x2a8ba0f | 0x2253210 | 0x22534a0 | 0x2414b20..0x241503f |
| 0x3c1479d | 0x4180ab0 | 0x4180d40 | 0x421f360..0x421f87a |
| 0x5480bbe, 0x5481b6e | 0x52b2230 | 0x52b24b6 | 0x54a8880..0x54a8d9a |

The serializer's map flag is at +11. At +0 it holds a pointer to the
output vector. The referenced vector contains capacity at +0, data
at +8 and length at +16. Each row counts nondefaults, then emits
`ln R C P t no f r a s` in that order. The four unsigned words are at
+0, +8, +32, +40, the two signed words at +16 and +24, and the 12 time
bytes at +48. The `a` index at +60 selects `e i z u p`, with 0 omitted.
The `s` byte at +61 selects `s v`, with 2 omitted. For the dynamic
`a` key, 0x2414b20 passes a literal, length and promoted index. Both
constant-key variants pass the address at +60. These field types and
the name Ust are compatible interpretations of the writer and
[reader](../RE-001-node115-l1-ust-row/). Their application meanings,
exact source types and provenance of the original source remain open.

| Row | First capacity check | Growth call | Result check | Reserve fallback | Byte store |
| --- | --- | --- | --- | --- | --- |
| 0x2414b20 | 0x2414e45 | 0x2414fd7 | 0x2414fdc | 0x241502f | 0x2414e65 |
| 0x421f360 | 0x421f67d | 0x421f808 | 0x421f80d | 0x421f860 | 0x421f69d |
| 0x54a8880 | 0x54a8b9d | 0x54a8d28 | 0x54a8d2d | 0x54a8d80 | 0x54a8bbd |

A true `f` at +62 selects 0xc3. Equality of capacity and length first
takes a fallible grow path. The code requests `max(8, 2 * length)`
with byte width and alignment one. A zero result tag installs the new
pointer and capacity. On error the row returns the three words
`0x8000000000000000, 0, 0x2600000003` through the key-error tail.
Both fast and grown paths convert marker 0xc3, check capacity again,
then append and increment length. A second equality has its own
reserve-and-handle path. That fallback is present in the machine code.
No successful growth in the fixtures required it.

The [compiler output](compiler.json) explains this with rmp-serde
1.3.0's `FallibleWriter` calling `try_reserve` before
`extend_from_slice`. All three 233-byte `finish_grow` and 142-byte
`do_reserve_and_handle` bodies agree with the same builds outside
their relocation fields. Each reserve helper calls its own growth
helper. The remaining indirections resolve through #115's RELATIVE
records to the same four allocator endpoints and one error endpoint.
[records.json](records.json) retains the individual cells, addends,
symbol roles, site addresses and comparisons. These are observations
of linked destinations. They do not establish final library identity.

## Reproduce

Run from repository root in fresh directories on Linux x86-64 with
Rust and Cargo 1.95.0 (LLVM 22.1.2), a C toolchain, Python 3.12.3,
pyelftools 0.32 and Capstone 5.0.7. Each build uses its own empty Cargo
home, offline, locked dependencies from the
[TWAP harness](../RE-006-node115-orderbook-twap-writers/harness/),
and one build job. The initial capture used `--save` on the comparison
with two build roots. The command with no roots replays saved objects.

```sh
p=research/work-items/RE-009-node115-abci-ust-borrowed
bash "$p/build.sh" work/ust-borrowed-a
bash "$p/build.sh" work/ust-borrowed-b
python3 -B "$p/verify_borrowed.py" work/ust-borrowed-a work/ust-borrowed-b
python3 -B "$p/verify_borrowed.py"
python3 -B -m unittest discover -s tests -p 'test_abci_ust_borrowed_115.py' -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[ust.rs](ust.rs) adapts the earlier MIT
[buffered Ust probe](../RE-009-node115-abci-ust-fields/ust.rs).
The `f` error path has a cold hint and propagates the original error.
The fallible length-writer instances and several vector element widths
remain callable, including the zero-sized case that retains the element
size guard in reserve. [build.sh](build.sh) changes only scratch vendor
copies. It exposes FallibleWriter for the capacity tests, outlines
length, integer, string and newtype writers, inlines the bool write,
isolates marker conversion and allows constant nil conversion.
These are compilation hypotheses for a focused probe.

The probe uses edition 2021, opt-level 3, checked overflow, ThinLTO,
two codegen units, one LLVM thread, saved unlinked objects and
`-Cpasses=lower-constant-intrinsics,codegenprepare`. A preliminary trial
with CodeGenPrepare alone failed with SIGILL inside that LLVM pass
while compiling a formatting function. Lowering constant intrinsics
first allowed the chrono case to compile. The
[sequence-element probe](../RE-001-node115-dated-seq-element/)
also found a three-byte difference after growth without the extra
preparation pass. Here the plain controls retain all body lengths but
compare a dword against one and branch on inequality. #115 compares
a byte against zero and branches on equality. All three differences
in each form are outside the masks. No claim about original flags.

## Implementation and comparison

| Borrowed row | Raw equal | Equal outside RELA | PC32 literals | PLT32 calls |
| --- | --- | --- | --- | --- |
| 0x2414b20 | 1,199 / 1,311 | 1,179 / 1,179 | 10 | 23 |
| 0x421f360 | 1,182 / 1,306 | 1,178 / 1,178 | 9 | 23 |
| 0x54a8880 | 1,198 / 1,306 | 1,178 / 1,178 | 9 | 23 |
| Total | 3,579 / 3,923 | 3,535 / 3,535 | 28 | 69 |

[bodies.bin](bodies.bin) concatenates the whole unplaced compiler
STT_FUNC sections, first 1,311 bytes and then 1,306. The two
constant-key targets reuse the second section. Only actual four-byte
PC-relative operands with addend −4 are masked. Every literal and
call role is checked against its decoded destination. The complete
CIE matches directly. Each 80-byte FDE matches after placing its CIE
distance and initial PC. There is no LSDA. Repeat comparisons ignore
compiler-generated symbol suffixes and the object-local position
of the verified CIE. The two forms match exactly one of 15 and two
of seven same-sized .text FDEs respectively.

[Offline results](offline.log) include both profiles of each build.
The shared wire tests check all 1,024 omission patterns, the layout,
epoch, tags and integer boundaries. [growth.rs](growth.rs) forces a
single realloc failure on one known test vector, checks the requested
capacity at 18 map/array boundaries, then checks retry and one spare
byte. It distinguishes an out-of-memory error writing the key from
one writing the marker and verifies the partial output stops before
`r a s`. The fail-once allocator is confined to Rust test binaries.
The comparison rejects 3,535 fixed-byte flips, 388 operand-byte flips
and six size changes. A false marker changes two fixed bytes. A wrong
`r` literal preserves the entire instruction stream and fails the
separate data check.

## Limits

Three newly compared first-party windows, zero raw-identical,
three relocation-qualified. No buffered, helper or data registration.
The marker conversion is raw-equal. The time newtype and abstraction
field helpers agree outside their operands. The map and array length,
string, integer and optional-field helpers differ in extent in this
build. Their hashes and measured sizes remain in the report.
Unresolved items include transitive helper and data closure, full
timestamp behavior, final placement, runtime state replay and component
identity. No gate change. Next isolate which inlining context preserves
the second capacity test in the optional `s` helper at 0x43091d0.
