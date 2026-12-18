# RE-010 #3920 · MainOrHip3 field specializations

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which outstanding callee frames in the [scope scan](../RE-007-node115-dex-registry-scope-closure/)
are serializer dependencies? Can the mismatched pretty JSON df field
from [the JSON probe](../RE-010-dex-json-moh/) explain two other sites?
This packet uses both parent census hashes in [census.json](census.json).
The MIT probes reuse the locked harness from 0804ea93f0. The first two probes retain their
source and dependency versions. A third build tests the JSON key type. No first-party credit or gate change.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, rustc 1.95.0 and the parent packets' locked Cargo cache, run

~~~sh
p=research/work-items/RE-010-dex-moh-fields
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -Bu "$p/census.py" >work/moh-fields.log
cmp "$p/offline.log" work/moh-fields.log
for pair in '2cec9a0 2ceca64' '567af50 567b014' '21f6c40 21f6d62' \
            '4127370 4127492' '5270160 5270282' '417f870 417fd56' '4170660 4170969'
do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
~~~

[census.py](census.py) compiles three drivers in separate fresh caches
using `cargo +1.95.0 build --offline --locked --release -j 5`, Rust 2021,
opt-level 3, checked overflow, ThinLTO and save-temps. The JSON build remaps
the serde_json 1.0.154 path, the MessagePack build the rmp-serde 1.3.0
path, exactly as in the parents. No probe or captured binary execution.
The initial run used --write. The default run recomputes and checks the
complete outputs, including all mismatches.

## Evidence

ELF virtual addresses, exclusive ends. Each incoming call is inside
the caller FDE recorded in the census. Counts compare complete STT_FUNC
sections against target FDEs. The final column excludes relocation bytes.

| Caller instruction | Target interval | Field | Raw | Outside |
|---|---|---|---:|---:|
| 0x2bc25fd | 0x2cec9a0..0x2ceca64 | JSON df | 156/196 | 156/156 |
| 0x549d207 | 0x567af50..0x567b014 | JSON df | 161/196 | 156/156 |
| 0x2bc21f5 | 0x21f6c40..0x21f6d62 | MessagePack ss | 278/290 | 274/274 |
| 0x44fc5b6 | 0x4127370..0x4127492 | MessagePack ss | 278/290 | 274/274 |
| 0x549d6b5 | 0x5270160..0x5270282 | MessagePack ss | 278/290 | 274/274 |
| 0x4127782 | 0x417f870..0x417fd56 | df collect_seq | 1179/1254 | 1174/1174 |
| 0x4129042 | 0x4170660..0x4170969 | df collect_seq | 734/777 | 729/729 |

Both JSON callers add 0x48 to RBX. The helpers supply the df key
themselves at 0x60c3a3 and 0x928e76. At 0x2cec9d8, remaining capacity
zero or one takes the two-byte reserve path. At 0x2cec9e2 the store
writes a colon and a space. A nonzero collect_seq result bypasses the
byte store at serializer +0x20. The checks for tag one before and after
the key lead to distinct panic locations. Both pairs of locations bind
ser.rs lines 747 and 664, column 42, via RELATIVE path pointers to
0x449ad3. The panic slot at 0x64df730 resolves to 0x1680e60. This
196-byte object remains a length failure at 0x4501520 (51 bytes).

Each ss caller passes the address at +0x90 in R8 and length two in
ECX. The key addresses are 0x60c3a1, 0x7d0782 and 0x928e74. At
0x412738e a nonzero byte at writer +0xb selects the key write.
The qword equal to 2^63 + 1 selects nil (0xc0) at 0x41273cf.
On a full buffer the doubling path uses a floor of eight and calls
finish_grow. Failure stores 0x2600000003 at result +0x10. The other
option arm calls the corresponding 985-byte Hip3StarState serializer.
All three of these serializers qualify in the same MessagePack build.
The [167-byte Vec helpers](../RE-007-node115-dex-registry-codec-167/)
are distinct from these fallible writer instances.

## Implementation and comparison

The fee loops bind through the 87-byte field helpers in the
[MessagePack comparison](../RE-010-dex-moh/). This replay requires the
same collector records, including symbols, relocations, placement,
CIE, CFI and LSDA, and repeats the nested fee checks. It registers each
of those previously unregistered collectors once. The other five
functions have no LSDA. The unwind comparator allows four bytes of
terminal CFI padding. There are 35 PLT32, 17 GOTPCREL and 12 PC32
fields of four bytes each, all with addend −4. Conditional placement
uses observed destinations. The comparison rejects opcode corruption
and omission of each field. Redirected operands survive masking and
fail placement. Each incoming displacement and each JSON string has a
separate mutation check.

[The log](offline.log) covers seven distinct target frames, zero raw
matches and seven relocation-qualified matches, 3,064/3,293 raw and
3,037/3,037 outside fields. [bodies.bin](bodies.bin) holds four
unplaced source bodies (2,517 bytes). Repeated copies share offsets.
All seven are vendored dependencies allocated to dex-registry.
The counts include neither the parent comparisons a second time nor
any transitive callees.

## Joining the JSON calls

The original JSON driver emits 1,789 bytes for the df loop. The
[map-pair probe](../RE-002-i3929-json-collect-seq-p10/) at 88fcd36a12
qualifies the two 1,701-byte loops using a stand-in P<4> payload. The
additional build here follows the Rust symbol from the alternate df field
to the loop and from there to the actual projected DeployerFeeState
serializer. This replaces the stand-in at that call boundary.

Use the same JSON staging with [Cargo.lock.in](Cargo.lock.in). It
adds the map-pair probe's json-seq-ext path dependency, using its
derived X2(u64) for the fee bucket key, and selects the repository's
itoa 1.0.11. Cargo produced the lock in the staged directory with
`cargo +1.95.0 update --offline -p itoa`. Both paths are local.
The census replays this build with --locked. Both 196-byte fields
still qualify with the same unplaced bytes.

| Loop | Raw | Non-relocation | Integer writer | Fee serializer | Fee raw |
|---|---:|---:|---|---|---:|
| 0x2526010 | 1606/1701 | 1605/1605 | 0x243c060 | 0x2bc4a40 | 613/685 |
| 0x5008ba0 | 1624/1701 | 1605/1605 | 0x54282a0 | 0x549f240 | 622/685 |

Both unplaced loops hash to the previous map-pair result. In each,
the PLT32 operand at decimal offset 534 calls the matching 322-byte
unsigned writer. The operand at 765 calls the 685-byte fee writer.
The reserve calls resolve to the same functions as in the respective
field writers. All six direct callee bodies qualify with unwind checks.
The memcpy slot 0x64df508 is a GLOB_DAT import. The two overflow
Locations bind ser.rs lines 1989 and 1979 column 9. Their GOT slots
resolve to 0x1681e40 and 0x1681da0. See joined.chains in census.json.
None of these checks adds an extra window.

Exploratory controls using just X2 with itoa 1.0.19 gave 1,701 bytes
with the first unmasked difference at +512 decimal. A locally derived
key gave the same size with the first difference at +533. Changing
only itoa to 1.0.11 gave 1,773 bytes. These are build constraints.
The original newtype and crate placement remain unknown.

## Limits

In the original builds twelve of sixteen distinct field callees qualify. The JSON sequence
loops 0x2526010 and 0x5008ba0 give 1,789 vs 1,701. The string writer
gives 1,184 against 1,270 at 0x41c6110 and 1,201 at 0x57cf860.
The five fee edge extent failures remain as in the parent. No inference
of unique generic arguments, final link placement, deeper data or
vtable closure, or complete component denominator. Next check the
remaining write_str variants and their length and growth branches.
