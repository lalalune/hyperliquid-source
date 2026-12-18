# RE-010 #3920 · MainOrHip3 field writers

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Can one Rust definition explain the two
MessagePack writers of the clearinghouse field `moh` left open by the
[scope census](../RE-007-node115-dex-registry-scope-closure/)?
Can the nested fee encoder distinguish otherwise identical candidates?

## Reproduce

Base 2de79fe31a. The [parent probe](../RE-007-node115-dex-registry-rmp-records/probe/)
from 0804ea93f0 has Git tree dc977db1a9fec20d7ed31145a73f9f55d65f1fc3.
Use its manifest template, lock and MIT Rust, plus this packet's Rust
fragments. Python 3.12.3, pyelftools 0.33 and rustc 1.95.0 on Linux x86-64.
Run from the repository root. The first command populates a cold Cargo cache.

~~~sh
q=research/work-items/RE-010-dex-moh
python3 -Bu "$q/census.py" --fetch
python3 -Bu "$q/census.py" >work/moh.log
cmp "$q/offline.log" work/moh.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

[census.py](census.py) stages under work, resolves the two manifest path
placeholders to repository dependencies and runs two fresh offline
`cargo +1.95.0 build --offline --locked --release -j 5` builds with
`-C save-temps` and a Rust path remap from the absolute repository
`src/node-runtime/vendor/rmp-serde-1.3.0` directory to the captured
`/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde` prefix. Rust 2021, opt-level 3, overflow checks,
ThinLTO, serde 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0.
No inline changes to dependencies. No linked probe, captured node or visor
execution. The optional `--write` mode emits the two evidence payloads.
The normal run recomputes and compares both files byte for byte.

## Evidence

| Caller FDE | Direct call | Writer FDE | Raw equal | Fields | Outside fields |
|---|---|---|---:|---:|---:|
| 0x4481b40..0x448216e | 0x44820b6 | 0x44fc220..0x44fc64e | 922/1070 | 37 | 922/922 |
| 0x4481380..0x4481b3a | 0x448194e | 0x44f6f40..0x44f76ba | 1762/1914 | 38 | 1762/1762 |

The first caller loads RDX from the address of the field at +0x378.
At 0x44fc241 the writer tests the byte at serializer +0xb. If nonzero
it emits the three bytes at 0x7d1b04. The other writer uses +0x1b and
inlines the short key. The Main tag is the qword 2^63 at value offset zero.
Both paths emit a single-entry map with a four-byte variant key.
Main uses field offsets +8, +0x28, +0x48, +0x58. Hip3 writes limits
at +0xf8, follows the pointer at +0x128 for schema and writes state
at +0xd0. The Hip3 count starts at three. It increases independently
when the qwords at +0x30 and +0x78 are nonzero and the one at +0x90
differs from 2^63 + 1. The optional fields use offsets zero, +0x90
and +0x48 in wire order. A field error bypasses the remaining writes.
For the exact operands run

~~~sh
for pair in '44fc220 44fc64e' '44f6f40 44f76ba' '4127370 4127492' '4170660 4170969' \
            '417f870 417fd56' '41bef00 41bf143' '41d16b0 41d17ef'
do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
~~~

## Implementation and comparison

[envelope.rs](envelope.rs) puts a non-inlined boundary around one
SerializeStruct field. The temporary driver retains Envelope and Others
instead of pinning the enum serializer directly. The guard follows the
[state encoder](../RE-012-node115-state-encoders/types/src/lib.rs)
with last_bucket as u64 and bucket_millis as NonZeroU64. Removing
the extra Cap2 consumer lets rustc specialize the final limits field.
The previous two-u64 guard gave 274 and 533 bytes against 271 and
521. Retaining Cap2 also gave 558 and 926 bytes against 542 and
910 for the limits writers. Both pairs now qualify. The positive
guard reads last_bucket at +8 and bucket_millis at zero. This
constrains layout without establishing a Rust validity invariant. The ss projection uses
Option of Hip3StarState and skips None. The separate default-comparison
control adds PartialEq and compares with the default option. It emits
1,185 and 1,983 bytes, so neither writer qualifies. This distinction
is observable even with the same wire omission condition.
The matching ss field helpers at 0x4127370 and 0x41277b0 support the
option inference. The first still has a nil branch at 0x41273b3.

[fees.rs](fees.rs) passes the bucket collection by reference to collect_seq.
[buckets.rs](buckets.rs) supplies the borrowed iterator. The probe models
the nonempty test with a separate count word. It does not enforce the
container's invariants. The parent Backstop projection and the padding
around the bucket vector remain layout hypotheses.

[census.json](census.json) contains input hashes, target frames, original
RELA rows, source symbols, raw comparisons and destination assignments.
[bodies.bin](bodies.bin) concatenates the unplaced writer sections.
Both full STT_FUNC extents qualify only after accounting for relocations.
There are 21 PC32 literal fields and 54 PLT32 calls. All are four bytes.
The addend at decimal offset 381 in 0x44f6f40 is +8. This reads from
0x7d0728, twelve bytes into the guard key at 0x7d071c. The other 74
addends are −4. The Main and Hip3 literals use nonzero symbol offsets in
a merged object section. Each complete literal matches target rodata.

Placement uses the observed destinations. It is conditional on the
bindings in the record. A changed opcode or omitted field fails masked
comparison. A redirected displacement passes masking but disagrees
with fixed placement. Corrupted literals fail data equality. Both
writer FDEs are 76 bytes, with equal CIE and CFI after placing the PC
and CIE pointers. Neither has an LSDA. The check uses the
[cap-tree unwind comparator](../RE-010-dex-cap-tree/tree.py).

## Results and limitations

The [offline log](offline.log) counts 2,684/2,984 raw and 2,684/2,684
outside the 75 fields for two distinct writer FDEs. No raw-equal
writer. Two object symbols reproduce the second writer. Both reach
a qualifying 87-byte df helper at 0x4129010, but only one follows it
to the 777-byte collector at 0x4170660. That collector compares at 734/777 raw, 729/729 outside twelve fields.
Both 84-byte FDEs and the 40-byte LSDA pass the unwind check. The
other candidate gives 1,258 bytes.
The first writer's df helper at 0x4127750 qualifies and reaches
0x417f870. This collector compares at 1,179/1,254 raw and 1,174/1,174
outside 20 fields. Both 84-byte FDEs and the 56-byte LSDA match after
frame placement. Together the collectors compare at 1,913/2,031 raw
and 1,903/1,903 outside 32 fields. Each target gets one comparison
regardless of repeated calls, candidates or builds.

At 0x417f939 the end address uses 48 bytes per bucket. The loop
advances by 0x30 at 0x417f993. The value starts at the bucket base.
The key address computed at 0x417f9a5 points 40 bytes into it.
The buffered path passes both addresses to 0x41bef00 at 0x417f9de.
The streaming path calls 0x41d16b0 at 0x417fa70, where the key
is read as a qword at 0x41d177f before the unsigned integer write.
The fee value follows at 0x417fb32. The branch at 0x417f896
selects buffering for lengths above u32::MAX. The buffered count
increment checks for u32::MAX at 0x417f9f5.

Using u64 shares the key serializer with another bucket consumer.
The usize control retains the 1,070-byte writer and 87-byte field
helper but produces an 857-byte collector. The result depends on
monomorphization. A separate exploratory build retaining an additional
Buckets<usize, u64> consumer also produced a 1,254-byte section.
That length alone earns no credit. The original key type is unknown.

Both collector call paths resolve to the same 579-byte pair writer at
0x41bef00 (543 raw equal). The 319-byte key writers at 0x41d16b0
and 0x41cfc10, both tuple ends and 0x44a1660 qualify too. These
six previously registered functions are checked as dependencies only.
Five further bodies fail by extent, as recorded under `fees.edges`.
They are the two unsigned writers, both sequence ends and
0x44a1410. The last gives 595 vs 578 without the parent probe's
float inlining control. No recursive equivalence beyond this boundary.

Both overflow sites use the same 24-byte Location at 0x6481ff8.
With the path remap, the bytes and the 61-byte path at 0x43ec7e
match, including line 525 column 17. Without it the local path length
was 79. The RELATIVE pointer and four GOT slots are checked against
the target. External allocator and panic bodies and the unwind PLT
implementation remain outside this comparison.

Twenty-three of 27 distinct direct callees qualify in the same build,
including the four header writers and both schema and state pairs.
The four extent failures are string writers 0x41c6110 and 0x41c6610
and set collectors 0x41614a0 and 0x4177e10. No helper
registration here. Only writer operands receive the full key and
callee checks. Nested helper placements stop at the recorded addresses
except for the df traversal. Original types, the enclosing house,
deeper data and call bindings, JSON writer 0x449f3b0, link layout and
the component denominator remain open. No gate change. Next compare
the two sequence ends with additional serializers retained.
