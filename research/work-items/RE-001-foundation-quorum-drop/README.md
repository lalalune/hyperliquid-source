# RE-001 #3906 · Which quorum fields survive a failed first drop?

Foundation, rust-core dependency. Linux x86-64 hl-node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 770c60c5f7. Static comparisons using the same locked RE-008 probe
as [the ValueState readers](../RE-001-foundation-value-seq/).

## Evidence

Complete .text FDEs, ELF VAs with exclusive ends. Subtract 0x1000 for
file offsets. The first two columns give caller FDE starts and E8 sites.

| Caller | Site | Drop range | Second map cleanup |
|---|---|---|---|
| 0x1a11880 | 0x1a11f6d, 0x1a1225b | 0x187e6d0..0x187e7d8 | 0x187fe30 |
| 0x2687a60 | 0x2687cfb | 0x26aaa20..0x26aab28 | 0x26aa660 |
| 0x268b5a0 | 0x268b870 | 0x26aaa20..0x26aab28 | 0x26aa660 |

The 3,068-byte MessagePack tuple reader calls the standalone drop.
The 780-byte copied-sequence and 826-byte MessagePack vector readers
call the pair drop. The comparator also checks each full caller outside
its object relocations and requires these four sites to reference the
corresponding drop symbol at identical offsets. The other two pair calls per vector reader
go to 0x22fc4b0. Remaining caller operands are unchecked here. No caller or helper bytes are counted.

In the standalone case the capacity words are at +0 and +32. The pair
uses +8 and +40. Both use the high-bit-only sentinel for a tree and
skip a zero-capacity deque. Both deque sizes are capacity times 96
(shift by five and multiply by three). The first tree goes to 0x2478910.
The second tree drains via 0x2448aa0. The landing pad adds 32 or 40 to
the saved input address before dropping the second map. These two
171-byte map drops match their respective compiled helpers including
bindings to 0x2448aa0 and the sized free slot at 0x64df4a0. Substituting
the other map helper still passes a mask-only comparison. It fails the
edge check. This is why the two cleanup addresses are kept distinct.

## Implementation and comparison

The harness models a HashHardQuorum containing a digest and two L1Maps
with 20-byte keys and a Signature value. The standalone model comes from
CGU 00. CGU 10 supplies the u64 pair. Its VecVisitor uses a 104-byte
stride (see 0x2687aa4). AbciDigest and L1Hash pair symbols alias the same
section. These layouts cannot identify the digest type or distinguish
Address from CValidator by stride alone. Only one pair is counted.
The other similar bodies at 0x1d977d0, 0x26b7430, 0x24298f0 and 0x24aabb0
are outside this comparison.

## Negative comparison at 0x22fc4b0

Sites 0x2687cbd, 0x2687d1c, 0x268b81d and 0x268b88c use a second
compiler symbol for the same pair layout. Its CGU 09 definition has
264 bytes. The target range 0x22fc4b0..0x22fc5a8 has 248. Its deque
branches precede the tree calls. In particular 0x22fc4c4 uses JO,
whereas 0x26aaa34 uses JNO. Reversing the two enum variants at line 90
in the staged l/src/lib.rs produced 264 bytes again. No credit for this
candidate. The call sites narrow the type of a previously opaque helper
in [the history split study](../RE-009-node115-abci-history-split-off/).
The eight-byte prefix, two maps and 96-byte rows are supported.
The digest and field meanings remain inferred.

## Reproduce

From repository root with the locked dependencies cached, Linux x86-64,
Python 3.12, pyelftools 0.33 and Rust 1.95.0. Use fresh directories.
Compilation and ELF reads only. No captured program or probe runs.

```sh
d=research/work-items/RE-001-foundation-quorum-drop
python3 -B research/work-items/RE-001-foundation-value-seq/stage.py work/qmodel9
for dir in work/q9a work/q9b; do
  (export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/$dir" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
   cd work/qmodel9
   cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu)
done
python3 -B "$d/census.py" work/qmodel9 work/q9a work/q9b
(cd "$d" && sha256sum -c MANIFEST.sha256)
for v in 0x187e6d0 0x26aaa20; do
  objdump -d -Mintel --start-address=$v --stop-address=$((v+264)) artifacts/node/115/hl-node
done
```

For the variant-order experiment, stage another copy, change
`Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>)` to
`Large(BTreeMap<K, V>), Small(VecDeque<(K, V)>)` in l/src/lib.rs and
build as above. Compare symbol sizes in both experiments with
`nm -S --defined-only "$dir"/x*/release/deps/*alt_state_decode.*cgu.*.rcgu.o.rcgu.o | grep '13drop_in_placeTyINt.*14HashHardQuorum.*10AbciDigest'`.

Append `--write` to the census command to regenerate [census.json](census.json)
and [bodies.bin](bodies.bin). Both compiled body hashes agree with the registrations
in e73b69167d. These are independent witnesses for the map pair study.
Neither interval receives additional credit here.

## Results and limitations

[Offline log](offline.log). Two builds agree on the extracted bodies,
relocations, caller checks, CFI instruction bytes and 32-byte LSDAs.
Both CFI and LSDA match #115. Two relocation-qualified, zero raw-equal,
zero unmatched. Raw bytes agree at 240/264 and 236/264 respectively.
All 472 non-relocation bytes agree. Four PLT32 and three GOTPCREL fields
per body, each four bytes with addend -4, have checked destinations.
The 4,224 single-bit flips, length changes by one, one-byte shifts and
swapped exceptional edges fail. The yield is two distinct bodies.

No gate change. First-tree and dying_next implementations, CIE, personality,
type names, other caller edges, linked layout and whole-ELF identity remain
open. No vtable dispatch observed in these drops. The [pair study](../RE-001-foundation-map-pairs/)
reproduces the shorter pair drop. Next compare the remaining caller operands.
