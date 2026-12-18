# RE-010 #3919 | Locus u row and nested stamp with two MessagePack sinks

Component exchange. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 99ca2fd252. Static only. Does the other sink in the Locus row collector
encode the same default predicate, and what fields survive inside o?

## Evidence

Exclusive ELF VA ranges follow. The [borrowed writer packet](../RE-009-i3923-exchange-locus-u-tracker-115/README.md)
covers 0x2bb3ca0. The same collector at 0x2231770 calls that writer at
0x2231af2 and the owned one at 0x2231c7b. The latter is on the path from
0x27610b0 through the u field writer 0x2830040. The first two calls
are at 0x27615b0 and 0x2830159. [census.json](census.json) checks the
corresponding direct chains for all three copies, from each enclosing
record down to the nested writer. This is selected caller evidence,
not a full incoming-edge census.

* 0x2bb3ef0..0x2bb41e0 (752 B). At +0x14 the value at row offset 32
  is tested against zero. The next three words at offsets 40, 44, 48
  must be 0xf6401a, 0 and 0 for omission. The record count is two minus
  this conjunction. Byte +27 of the serializer selects map or array.
  Named keys are inline fixstr1 bytes a1 6f and a1 74. The nondefault
  o branch passes row+32 to 0x2756a80 at 0x2bb3fe0. The t branch walks
  the hybrid set representation at offset zero and calls 0x2245c90.
* 0x2756a80..0x2756ca5 (549 B). The nested map/array size counts
  **two independent nondefault tests**. Zero n skips the uint call at
  0x2756b4f. A time equal to the three-word default skips the other
  call. Thus the two one-field cases differ in payload even in compact
  mode. Named keys are n and t. The reference at 0x2756ba8 is to the
  four bytes Time at 0x459f78. The call at 0x2756bbf takes that name,
  length four and a pointer to the remaining 12 bytes.

* 0x27568f0..0x2756a78 (392 B) and 0x420c6c0..0x420c843 (387 B)
  both take a borrowed sink. They call write_str on the separate n
  and t constants. The 392-byte body calls collect_str at 0x227e960
  with two extra levels of indirection. The 387-byte variant passes
  Time to 0x41a0380. The 0x27568f0 call is at 0x2bb3d75 in the
  previously matched borrowed Tracker. The corresponding call from
  0x36923b0 goes to the 387-byte variant. Thus two different
  compiler paths implement the same source-level omission tests.

The parent predicate agrees with omission exactly when neither inner
field would be emitted. The Rust reconstruction uses a default u64 and
a Time newtype around chrono 0.4.38 NaiveDateTime. This is a supported
layout and serialization inference. Tracker and Stamp are working names.
The stamp is shared, including a call from 0x2418cc0 at 0x24190dc and
a branch from 0x2457f50 at 0x2457fa1 (scratch E8/E9 scan). Exchange is
the research allocation based on this path. Exclusive ownership and
domain naming are open.

## Implementation and comparison

[take.rs](take.rs) instantiates the earlier locked Tracker probe with
an owned Vec sink. [locus.rs](locus.rs) and [driver.rs](driver.rs)
instantiate the independently reconstructed nested Stamp. The latter
uses a temporary copy of vendored rmp-serde 1.3.0 with inline(never)
on the main serialize_newtype_struct method. The target's separate
0x226cf70 call motivates retaining this boundary. Only the temporary
source receives the attribute. [borrow.rs](borrow.rs) uses the same Stamp definition with a borrowed
Vec sink and the unmodified rmp-serde source. A scratch copy of rmp
0.8.15 marks write_str and the two length helpers inline(never), matching
the three call boundaries in both targets. The four-CGU build retains
the newtype call while the eight-CGU build reaches collect_str. An
earlier eight-CGU experiment retaining just write_str produced 396 bytes
with a different branch around the first key.
The two-CGU outer probe and four-CGU
inner probe are separate ThinLTO compilations. No captured code enters
either. A combined experimental build with both writers address-taken
gave a 501-byte parent with an outlined L1Set writer at two CGUs.
An owned driver at sixteen CGUs gave 737 bytes with pointer reloads.
The unmodified four-CGU chrono experiment gave 554 bytes for Stamp.

[replay.py](replay.py) compares the fresh STT_FUNCs against all target
FDEs of the corresponding lengths, checking exact source and target
ranges and byte equality outside the actual compiler relocations. Each
mask is a four-byte PLT32 call or PC32 reference with addend -4.
The observations bind every operand to a fixed helper start or key/name data,
including all four reserve calls in each owned-sink function. These addresses were
obtained by disassembly. They check the bindings and earn no raw credit.
Changing any destination by one, flipping the low bit of each placed
byte individually, shortening or extending a placed body fails.
CIEs, CFA programs and ranges agree under unwind_compare_115, with
no personality, LSDA or type table. The 392-byte variant has a 64-byte
FDE tail in the object vs 60 in both targets. Four trailing DW_CFA_nop
bytes and the corresponding length remain a raw frame gap. Other
comparisons report equal. No vtable reference in these bodies.
Raw unlinked bytes are in bodies.bin. The raw comparison, actual
symbol names, masks, target hashes, frame bytes and helper results
are in census.json and offline.log.

| Representative | Raw | Equal outside operands | Other matches, control only |
| --- | --- | --- | --- |
| 0x2bb3ef0 | 720/752 | 720/720 | 0x36920c0, 0x548e200 |
| 0x2756a80 | 513/549 | 513/513 | 0x420c850, 0x5184f50 |
| 0x27568f0 | 360/392 | 360/360 | 0x5184a30 |
| 0x420c6c0 | 351/387 | 351/351 | no other match |

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33. From the repository root using two
new relative output paths under work. Build flags and locked dependency
paths are in build.sh. The drivers are compiled only.

```sh
p=research/work-items/RE-010-i3919-exchange-locus-sinks
(cd research/work-items/RE-009-i3923-exchange-locus-u-tracker-115 && sha256sum -c MANIFEST.sha256)
d=$(mktemp -d work/locus-sinks.XXXXXX)
bash "$p/build.sh" "$d/a"
bash "$p/build.sh" "$d/b"
python3 -B "$p/replay.py" "$d/a" "$d/b" > "$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_i3923_exchange_locus_u_tracker_115.py
```

Creation used --write, then --register with the existing
RE-008-alt-state-decoders/census.py registrar and make catalogue.

## Results and limitations

Four relocation-qualified representatives, 1,944 raw-equal bytes of
2,080, zero raw-equal whole bodies and zero unmatched representatives.
The two independent builds agree on all four probes. The outer probe still
calls a 90-byte Stamp stand-in. Only the separate probe recovers the
549-byte body. The owned newtype and reserve helpers match outside operands
at 172 and 142 bytes. In the owned builds the rmp 0.8.15 header helpers
are 488 vs 291 bytes, write_uint 926 vs 901, collect_seq 1,105 vs 831.
The borrowed sink header helpers also differ (445 vs 713) and
collect_str is 325 vs 337. See probe_helpers for all direct dependencies
of the representatives, including the 605 vs 172 borrowed newtype helper.
No credit for helpers, runtime behavior, link layout, data identity or
component completion. Next combine the two writers while retaining the
target's inline set iterator and resolve the remaining collect_str
helper difference at 0x227e960.
