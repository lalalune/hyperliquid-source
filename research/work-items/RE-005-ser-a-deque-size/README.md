# RE-005 signed deque size pass at `0x24e8860`

Serialization, closed issue #3907. The identity gate stays open. This packet
adds one dependency-tagged, relocation-qualified window. It claims no new
first-party or raw-equal body.

The input is the Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node`,
105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The inventory baseline is `42a0081a4573d2d320bd493baf903daecf3cabcb`.
All addresses are ELF VAs. The verifier parses files and compiles the probe.
It never launches the probe or the captured executables.

## Evidence

[The comparison](records.json) and [offline output](offline.log) cover
`0x24e8860..0x24e8a78`. The two independent builds use Rust 1.95.0
(59807616e), edition 2021, opt-level 3, ThinLTO, two codegen units,
overflow checks and tikv-jemallocator 0.6.0. The entry and its two helpers
have identical CIEs and CFA programs to their respective target FDEs,
with matching header entries, extents and no LSDA.

| Body | Extent | Equal before relocation | Equal outside relocations |
| --- | ---: | ---: | ---: |
| Deque size pass | 536 | 519 | 516 / 516 |
| Four-word helper, previously registered | 151 | 139 | 135 / 135 |
| Ordered varint, previously registered | 155 | 147 | 147 / 147 |

`bodies.bin` contains those three unlinked Rust function sections in order.
Only the first is registered here. The five 4-byte fields in that section
are the original compiler relocations. All remain zero in the object.
The verifier checks both compiler symbols and the linked probe destinations,
then independently reads the target displacements.

| Operand offset | Node #115 destination |
| --- | --- |
| 45 | `0x29360e0` for the logical deque length |
| 348, 376 | `0x2788050` for each group of four words. All four calls inside it reach `0x29360e0` |
| 526 | `0x643b688`, the overflow Location for `z_forks/bincode-fork/src/enc/write.rs` line 78 column 9 |
| 532 | GOT `0x64df520` to `0x1681da0`, addition overflow |

The probe models the observed source path and line explicitly. It shares
one Location across the entry and varint. The target varint uses a second
copy at `0x6440bd8` with the same file pointer `0x439c31`, length, line
and column. The panic helper uses the same 28-byte message as the probe,
`attempt to add with overflow` at `0x46eadd`. Its GOT slot `0x64df6b8`
reaches `panic_fmt` at `0x1680e80`, the limit of this check. Link layout,
Location sharing and whole-program panic behavior remain open.

## Implementation and controls

The independent model adapts the [earlier size model](../RE-005-node115-serialization-size-frontier-wave1/harness/)
with full ordered varints and four-word writes. Rust passes the result
address, deque and encoder in RDI, RSI and RDX. The loop walks both slices
of the ring in 96-byte strides. It charges 20 bytes in one operation at
`0x24e896b`, encodes word groups starting at +24 and +56, and charges
the final octet at +88. The signature interpretation follows the adjacent
[writing passes](../RE-005-node115-serialization-signed-deque-encoders/).
Names, source structure and original CGU count remain inferred.

The comparison probe uses a true `take_while` predicate and a borrowed
iterator to reproduce instruction order. The `next_row` control uses
`peekable` and `next_if`. Its extent and relocations agree, but it advances
the row pointer before storing the octet charge. Offsets 408 through 416
differ and this build earns no credit. The tests also reject changed
callees, file pointers, GOT addends, FDEs and census counts.

The [crate implementation](../../../src/bincode-fork/src/enc.rs) writes one
deque length, traverses in logical order and submits fixed byte arrays to
the writer in one call. Its safe overflow API returns an error where the
target panics. The [crate tests](../../../src/bincode-fork/tests/signed_deque.rs)
cover every partial size budget of a row, exact fit, wraparound, empty and
251-entry lengths, marker retention and a short output buffer. The buffer
test checks the local writer contract. The compiler comparison applies to
the dedicated probe.

## Lower mapped census

The [mapped inventory](../RE-005-node115-serialization-mapped-inventory/inventory.tsv)
has 83 serialization-owned FDEs below `0x4000000` totaling 35,740 bytes.
After this addition 81 have exactly coextensive registrations totaling
31,848 bytes. This includes the earlier 540-byte `0x2cd7d90` limb
decoder. No extent mismatches occur in this subset. The two missing
registrations are `0x298f160` (706 bytes, RLP flag pair, outside the
fork slice) and `0x2ce1dc0` (3,186 bytes, ABCI greeting hash).

These counts describe registrations only. Earlier placed operands receive
no identity credit here. The verifier reads the 13 integer names, 18
DecodeError jump destinations, 14 relative data references to the dedicated
CGU and the allocator slot. This checks target data, without claiming
compiled identity for all vtables or outbound helpers. The full component
denominator remains unknown. The next fork comparison is the three-variant
greeting hash and its error cleanup.

## Reproduce from the repository root

Use Linux x86-64, Python 3, the stated Rust toolchain, a C build toolchain
and the locked crates in the offline Cargo cache. The static check needs
only Python and the checked-out evidence.

```sh
p=research/work-items/RE-005-ser-a-deque-size
python3 -B "$p/verify.py" --rebuild --live
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_a_deque_size_115
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
python3 tools/byte_window_overlaps.py
```
