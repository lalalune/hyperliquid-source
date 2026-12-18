# RE-012 #3927 | Does the replica state Arc own a greeting?

Node-runtime on Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c93864ce11 plus the [replica counter packet](../RE-012-node115-replica-counter-5648a30/).
Static only, MIT probe. The single proposed window is a rust-alloc dependency.
No additional first-party or gate credit.

## Evidence

The original snapshot output model used Arc<u64>. At ELF VA 0x562bc33
the indirect call in its 98-byte cleanup reaches 0x5a8b8e0 via RELATIVE
slot 0x64e5be0. At 0x5a8b8e7 the callee forms the address of the payload
at allocation+16 and calls 0x5a50710. Both normal and unwind paths check
the -1 sentinel and decrement the weak count at +8. On last release they
pass 0xb0 bytes to slot 0x64df4a0. The 160 bytes beyond the header
agree with the live greeting and rule out the scalar model.

The payload cleanup jumps at 0x5a50762 to 0x5a5c000. Its exceptional
path calls 0x5a3f760 from 0x5a5c157. All three functions share the
unrelocated probe bodies of the live reader's cleanup chain at
0x5638bd0, 0x5644040 and 0x5624e60. The two families call the same
0x51dda90 iterator. This supports compatible ownership and destruction
of a common payload. The original enum and Rust type identity remain
inferences. The [greeting handoff](../RE-012-node115-gossip-snapshot/)
independently records the 0xb0 allocation on the live path.

## Implementation and comparison

[Build](build.sh) substitutes Arc<Live> into the replica model and
constructs an inert variant in the opaque dispatcher. The contents
are never executed. Two four-CGU builds preserve the two readers,
snapshot cleanup and live and pair drops. The reference to the Arc
slow path now has a payload-specific symbol. Four CGUs produce a
595-byte slow path, rejected against 100. Two two-CGU builds of the
same Rust produce the following complete functions. This comparison
uses separate compilation profiles. The two-CGU state and live readers
are 1599 and 1564 bytes, unequal to 1572 and 1560.

| ELF interval | FDE | Raw equal | Outside fields | LSDA VA |
| --- | --- | ---: | ---: | --- |
| 0x5a8b8e0..0x5a8b944 | 0x13aaba8 | 87/100 | 84/84 | 0x3eaed0 |
| 0x5a50710..0x5a507b6 | 0xfc4244 | 152/166 | 146/146 | absent |
| 0x5a5c000..0x5a5c16a | 0x13a9698 | 338/362 | 334/334 | 0x3e8088 |
| 0x5a3f760..0x5a3f80b | 0xfc38ec | 164/171 | 163/163 | absent |

All [nine records](census.json) retain original body digests, source
relocations, unwind bytes and target destinations. [Code](bodies.bin)
is concatenated in record order. [Replay](census.py) checks unique
native FDEs against object symbols, all call-site bytes and CFI except
placement fields and four additional trailing DW_CFA_nop bytes on
the state reader. It compares that reader to the earlier verified
object and tests the target against the common code. Only four-byte
PC32, PLT32 and GOTPCREL operands are excluded, each bound to its
observed destination. All 4,557 one-bit changes and 18 size changes
fail across the nine bodies. The two-CGU iterator is 922 vs 938 bytes.
No independent final-link placement, dispatcher, allocator, full unwind
or whole-program equivalence claim. Next trace which variants enter
the state cache and which are confined to live replies.

## Reproduce

From repository root after the three locked dependency builds in the
replica packet. Rust 1.95.0, Linux x86-64, ThinLTO and checked overflow.
[Offline results](offline.log) include the four-CGU control. Add --write
to the first comparison to regenerate the exports.

```sh
d=research/work-items/RE-012-node115-replica-arc-5a8b8e0
for x in a b c d; do
    n=2
    case "$x" in c|d) n=4;; esac
    bash "$d/build.sh" work/owner11$x work/locks10/release/deps work/base10/release/deps work/utc10/target/release/deps "$n"
done
python3 -B "$d/census.py" --builds work/owner11a work/owner11b --readers work/owner11c work/owner11d
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
