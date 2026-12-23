# RE-005 #3907 · Which copy does each serialization caller use?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `3873b18f3058328e1dbf1f534781f76b1cec99b2`. All addresses
are ELF virtual addresses. The capture is only read as data.

At the reference, 189 of the 193 first-party serialization windows
already compared equal without a mask. Three reused another function's
body and the fourth was an unplaced heartbeat prefix. Those four
accounted for all 78 unequal byte positions. This change keeps each old
row as `prior_candidate` in the [registry](../../byte-windows/serialization-i3907-call-bindings.json)
and uses the corresponding compiler section at its own address.

| Complete #115 FDE, end exclusive | Before | Unplaced Rust | Fields | After placement |
| --- | ---: | ---: | ---: | ---: |
| 0x26e2c30..0x26e2e73 timestamp | 573 | 553 | 7 | 579/579 |
| 0x2cf04a0..0x2cf0785 heartbeat prefix | 695 | 695 | 12 | 741/741 |
| 0x2dd2980..0x2dd2bd7 peer map | 579 | 567 | 8 | 599/599 |
| 0x4f353a0..0x4f353ff pending envelope drop | 89 | 75 | 6 | 95/95 |
| Total bytes | 1,936 | 1,890 | 33 | 2,014/2,014 |

[The records](records.json) retain unplaced compiler bytes for the
four windows, raw differences, bindings and hashes. [The placed file](placed.bin)
contains their concatenation. The labels on the heartbeat fields come
from the earlier joint build. The split build is checked against that
exact unplaced code, relocation map and linked literal contents. The
pending drop uses the roles of symbols checked in the new object.

## The two heartbeat cleanups

The [prior probe](../RE-005-node115-serialization-heartbeat-bindings/)
compiled one optional group destructor. Placing that symbol at either
address breaks two of the four calls. The original result is reproducible.
[probes.py](probes.py) retains it as a control. It then puts a concrete
`Prefix::read` in a groups rlib and a concrete [snapshot reader](outer.rs)
in a consumer. Both operate on the same Rust types. Retaining another
consumer of the set iterator in the library keeps the iterator step
out of line. Omitting it produces an 827-byte prefix and 121-byte
cleanup, versus 741 and 232 in the capture.

A single ThinLTO link now has two separate 232-byte functions. Their
object code is identical. The verifier follows section references and
the cross-crate symbol, then checks the following actual calls in the
new executable and the capture. Offsets name the first operand byte
in decimal. Local VAs are from the [recorded build](offline.log) and
are rediscovered from symbols on replay.

| Caller and operand | Local caller → callee | #115 caller → callee |
| --- | --- | --- |
| snapshot +24 | 0x2b970 → 0x21220 | 0x2702800 → 0x2cf04a0 |
| snapshot +645 | 0x2b970 → 0x2b320 | 0x2702800 → 0x2784440 |
| snapshot +838 | 0x2b970 → 0x2b410 | 0x2702800 → 0x2781da0 |
| prefix drop +15 | 0x2b410 → 0x2b320 | 0x2781da0 → 0x2784440 |
| prefix +705 and +723 | 0x21220 → 0x1ef10 | 0x2cf04a0 → 0x2e064e0 |

The first option is still owned by the prefix reader if reading the
second fails. After transfer, failure of the trailing map belongs to
the outer reader. Both #115 destructors have six common destinations.
The split probe has separate copies of several callees below them.
It demonstrates one compiler arrangement for these edges. Original
crate boundaries and a common address for each lower callee remain
unresolved. The group and set readers at 0x2707930 and 0x232b4e0
measure 351/353 and 564/885 bytes respectively in this build. Earlier
separate comparisons stand. The joint vector and tree problems remain open.

## The allocation failure path

Slot 0x64e87a8 names the 1,013-byte caller at 0x4faffd0. It copies
0x1e0 and 0x178 bytes to adjacent regions, initializes two words to
one at stack offsets 0x48 and 0x50, copies the 0x358-byte payload
to +0x58 and requests 0x368 bytes. On failure the exception table
for the call at 0x4fb032b selects 0x4fb036c. That landing pad passes
stack +0x48 to 0x4f353a0 at 0x4fb0374. Other arms call the block and
optional pair drops at 0x4fb0357 and 0x4fb03ac.

[Pending](pending.rs) adds two atomic counts to the existing
[consensus ownership model](../RE-008-node115-consensus-writer-depth/cleanup.rs).
The layout checks put the parent at +0x28 and the optional pair at
+0x188. Both the tail jump and exception call reach the same compiled
pair destructor. Its parent call and the block's parent call name
the same section as the root's. All four FDEs match after placement.
These are inferred ownership views. The non-owning fields of the block
remain opaque. This comparison preserves existing component attribution.

## Timestamp and peer map

The lower header calls the timestamp at 0x2cdc1ff and the same u32
reader as its fraction at 0x2cdc230. The [header-clock](../RE-005-node115-serialization-header-clock/)
sections distinguish the lower i64 and u32 helpers via the four-way
tables at 0x5fdc8c and 0x60be7c. The two timestamp sections match
before relocation. The 30-byte error template and four shared GOT
destinations are checked again.

The response call at 0x2e467ea reaches the lower
[peer-chain](../RE-005-node115-serialization-peer-chain/) map. Its +490
calls 0x23a3800. The other map calls 0x515d170. Both constructors span
381 bytes, but their +180 fields lead to 1,905 and 1,408 bytes at
0x1d0e4d0 and 0x4cbd730 respectively. Exchanging them fails. The other
lower operands select the row callback, vector reader, deque shrink,
insertion sort, long sort slot, allocator release and resume PLT.

## Reproduce

Run at the repository root. The recorded environment was Ubuntu 24.04
x86-64 under WSL2, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e) and LLVM 22.1.2. The existing RE-008
`Cargo.lock` for tikv-jemallocator 0.6.0 must be cached. The code uses
opt-level 3, checked overflow, five codegen units for each heartbeat
crate and 16 for the cleanup cdylib. Both links use ThinLTO and save
the objects. Only the independent Rust tests in [cases.rs](cases.rs)
execute. Their synthetic inputs cover four option combinations, 508
invalid tags, duplicate keys, both sides of the 64/65 split and every
proper prefix of two valid records (2,885 truncations).

```sh
p=research/work-items/RE-005-i3907-serialization-call-bindings
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B "$p/verify.py" --twice --control
python3 -B tools/run_tests.py tests --only test_serialization_call_bindings_115.py
```

`--write` made the initial record. The verifier recomputes it from the
two new probes and digest-pinned timestamp and peer sections. To recompile
the archived inputs with their own harnesses as well, use the cached
dependencies from the linked packets and run the following commands.

```sh
s=research/work-items/RE-005-node115-serialization
python3 -B "$s-header-clock/headers.py"
python3 -B "$s-peer-chain/chain.py"
python3 -B "$s-heartbeat-bindings/join.py"
```

[verify.py](verify.py) computes each displacement as destination minus
field VA minus four. Only zero compiler placeholders with a four-byte
PC32, PLT32 or GOTPCREL relocation and addend −4 are eligible. The
destinations are observed #115 bindings, including prior target research.
The placement function receives no capture bytes. It changes no other
byte. An independent disassembly checks all outgoing operands. The
tests corrupt each byte, swap six sets of helper bindings, truncate
bodies and perturb data, relocation and unwind records.

Thirteen supporting FDEs (4,820 bytes) receive no additional registry
credit. The CIE, personality, call-frame instructions and exception
tables agree. Four FDEs differ only by four terminal DW_CFA_nop padding
bytes, including the lower peer reader. The result is 193/193 placed
or linked windows (101,677 bytes) at this reference. No new function,
owner or acceptance gate is claimed. Full image linking, data and vtable
coverage, end-to-end behavior and the serialization identity review
remain open. A next check is whether the second-option set reader and
the prefix can match in the same build.

## Earlier candidates

`prior.bin` holds the three earlier copy bodies of `0x26e2c30`, `0x2dd2980` and `0x4f353a0` (1,273 B) as they stood
in `placed-strict.bin` and `placed-differing.bin` of RE-001-node115-exact-copy-registration at `ee3ee1205c`. A later
rerun of that packet dropped them from its archives, so each `prior_candidate` now reads its body here and carries
its own relocation list.
