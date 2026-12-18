# RE-001 #3929 | Heartbeat configuration and eleven shared file readers

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Source reference 6b6b0126a893b766d3040ab39d876eaae9e58058.
This extends the [eight review sets](../RE-001-node115-latency-buckets/).
No gate requested.

## Evidence

0x5a71ee0 loads the 24-byte name heartbeat_jailing_config via
0x64b89c0 and the Location node/src/consensus/heartbeat_tracker.rs
line 59 column 39 via 0x64b8d08, then calls 0x57d1dc0 at 0x5a72115.
That wrapper references base/src/file_mod_time_tracker.rs, writes
through 0x50dd6e0 and reads through 0x50dce20. The same reader
is called from the reload at 0x57d37c0, reached from 0x5a71e20.
The controller and the tracker constructor remain uncompiled here.

Both writer arms 0x5a72a20 and 0x5a72c10 load dry_run and
latency_ema_jail_threshold from 0x93b1f8 and 0x93b1ff, in that order.
The MessagePack arm loads a byte at +8, combines it with 0xc2 and
calls Marker::to_u8 at 0x57d0b20. The double at +0 reaches
write_f64 at 0x4e380c0. On input, 0x4aeedc0 references rmp-serde's
decode.rs and calls 0x483c4a0 twice. The latter matches the derived
field visitor byte for byte. A bool and f64 in that declaration order
are supported. The original Rust type name is uncertain.

The earlier cross-component list exposes five readers. Scanning .text
for direct E8 calls to the four error closures and decoding from each
enclosing FDE start with Capstone gives eleven readers, all with the
same four callees, the rmp literal at 0x91c30a and the extension
comparison at 0x159fca0. The [raw records](records.json) retain all 44
sites, the reader extents and the additional heartbeat calls.
The 115-byte closures at 0x50dd470 and 0x50dd4f0 have identical object
code but different messages at 0x43dbe3 and 0x43aa89. The RMP error
closure at 0x50dd570 uses seven signed relative entries at 0x91a3c8,
each checked against its object table relocation. The JSON error
closure is at 0x50dd610. Count four intervals totaling 588 bytes once.

## Implementation and comparison

[build.sh](build.sh) specializes the locked [tracker probe](../RE-012-node115-file-mod-time-tracker/)
with both recovered fields. The family variant adds five ordered
function references in [family.rs](family.rs). The comparison follows
each reference through its reification shim to the object symbol.
The cached upload uses the size and vector layout from the
[startup version probe](../RE-009-abci-startup-version/), with three
vector headers standing in for the payload. The time lock uses the
[field order and default](../../../src/node-runtime/src/time_lock/monitor.rs)
with a three-word timestamp and a plain 32-byte array. These stand-ins
test layout and call boundaries. They do not implement the payload,
timestamp or hex decoding. [write.sh](write.sh) uses the locked RE-009
writer probe and [limits.rs](limits.rs) for the two output formats.

| Complete FDE | Length | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x50db530 indexed upload reader | 1022 | 936 | 926 | 24 |
| 0x50dc740 sequence reader | 859 | 773 | 763 | 24 |
| 0x50dcaa0 time lock reader | 889 | 803 | 793 | 24 |
| 0x5258aa0 time lock JSON from_trait | 277 | 260 | 257 | 5 |

Only 0x50db530 and 0x50dc740 enter [census.json](census.json). These
two foundation registrations add 1,881 bytes, 1,709 raw equal and
1,689 fixed equal with 48 object fields. [The time lock packet](../RE-012-node115-time-lock-readers-50dad90/)
already compares 0x50dcaa0 and 0x5258aa0. Neither receives new credit.
0x5258aa0 is a serde_json dependency. It differs from the 277-byte
heartbeat helper 0x52580d0 at fixed offsets 80 and 227. The latter
helper matched only with serde_json/unbounded_depth enabled in these
two builds. Disabling it leaves the outer reader and reload identical
while changing 52 fixed bytes in the helper. Appending s to the second
field name leaves all three outer bodies unchanged but changes the
279-byte field reader to 289 bytes.

The [caller](../RE-001-node115-loc-edge-5a96309/) at 0x5a96140
calls 0x50dc740 at 0x5a9631b. The String probe sets edx to one for
the MessagePack call and measures 862 bytes. The target clears edx
at 0x50dca07 before calling 0x4b64f60. Substituting `Vec<[u8; 20]>`
matches the reader and the previously compared JSON entry at
0x5258520 (312/336 raw, 308/308 fixed). Its call at 0x525856c reaches
0x525de60, which calls 0x58ce580 at 0x525df21. The visitor advances
r13 by 20 at 0x58ce619. This supports a stride, leaving the original
element type open.

Exclude the 515-byte 0x525de60 from the totals. Its 435 fixed bytes
agree but the panic location at 0x64a41c8 points to read.rs line 570
column 9, whereas the probe references line 597 column 9. Both
agree on de.rs line 1750 column 17 at the other site. See the
separate rejected record in records.json.

[check.py](check.py) authenticates complete FDEs against the target.
Two builds agree across fourteen [comparisons](offline.log) including
twelve prior intervals, with 6022/6688 raw bytes and 5936/5936 fixed.
Only the 188 four-byte PC32, PLT32 and GOTPCREL fields are masked.
The output retains their addends, symbols, target destinations and GOT
relative addends. Each comparison rejects truncation, extension and
flipping the low bit of each byte in turn. CFI is checked after its
header and pointer fields, ignoring trailing zero padding. LSDA bytes
are compared where present. Observed target addresses do not establish
independent placement or transitive helper identity. In particular the
tracker references ARGUMENTS and ARGUMENTS+24, the latter initialized
to 3. The two target vtable slots at 0x63fe268 and 0x63fe270 resolve to
0x1568980 and 0x155fd80. Full object data, method identity, CIEs,
indirect control flow and whole-ELF layout remain open.

## Proposed inventory changes

[routes.py](routes.py) reads the complete FDE graph, including the
relative pointer, table, Location, string and upcast checks of the
[eight review sets](../RE-001-node115-latency-buckets/). It reconciles
the earlier members against the full registry and catalogue at
`9f757598e451611aa7126ef988a698cb2985461c` plus these two readers.
The intermediate delta in records.json tests our probe in isolation
against the older sets. Use [routes.json](routes.json) for the updated
comparison outcomes. In particular, the earlier bool and quorum misses
are superseded by the [alerter](../RE-012-node115-time-lock-readers-50dad90/)
and [optional replay](../RE-012-node115-gossip-reader-50db930/) builds.

All 15 incoming calls to the eleven readers are direct. The 0x50db530
sites are 0x4ec727a and 0x595b033. The [startup check](../RE-009-abci-startup-version/)
identifies the latter input as node_metadata. The sole 0x50dc740 call
is preceded by the Location base/src/fu.rs line 195 column 32.
The six fields of each call record in routes.json give caller
start, caller end, site, raw bytes, callee start and callee end.
Each reader has a distinct pair of JSON and MessagePack helpers,
followed respectively by calls to 0x50dd610 and 0x50dd570 on error.
All four adapters have exactly the same eleven observed callers.
No relocated .data.rel.ro slot names a reader. Registering individual
consumers as additional copies would double count this family.

Count the eleven readers (9,887 bytes) and four adapters (588 bytes)
once in foundation. Two adapters are raw equal and the other thirteen
intervals match outside relocation fields. This review allocation
retains all registry IDs, including three node-runtime readers and
five transport rows. Keep the heartbeat output pair provisionally
in node-runtime as for the existing JSON allocation. Consensus is
another plausible owner. Exclude the shared rmp-serde probe 0x4aeedc0.
Neither 0x4ec71b0 nor 0x5a96140 is allocated by its file call alone.

| Component | Members | Raw | Reloc | Placed | Extent mismatch | Untested |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 5885 | 255 | 5485 | 0 | 7 | 138 |
| transport | 227 | 89 | 130 | 0 | 5 | 3 |
| node-runtime | 762 | 169 | 563 | 1 | 3 | 26 |
| serialization | 192 | 102 | 48 | 0 | 0 | 42 |
| storage | 112 | 38 | 74 | 0 | 0 | 0 |
| consensus | 700 | 170 | 492 | 0 | 1 | 37 |
| abci | 2135 | 512 | 1607 | 1 | 0 | 15 |
| constants | 44 | 38 | 6 | 0 | 0 | 0 |
| Union | 10057 | 1373 | 8405 | 2 | 16 | 261 |

[members.tsv.gzip](members.tsv.gzip) retains one row per interval,
its basis, comparison, caller witness when present and data leads.
Placed denotes the two prior supplemental placement checks.
[external.tsv.gzip](external.tsv.gzip) retains 95,059 outgoing sites
including 1,659 distinct destinations of unknown ownership. Of 4,399
members sharing compiled bodies with differing reference vectors,
98 reduce to direct branch copies under the recursive byte checks
in [pairs.tsv.gzip](pairs.tsv.gzip). Keep separate VAs even then.
Source sharing does not establish helper identity. The non-full ABCI
suffix 0x141b1ff is excluded. The existing constants and codec
boundaries stand. Counts remain provisional, including storage with
15 unallocated targets and 120 indirect sites. No new
total_function_windows or gate change is proposed.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33, Capstone 5.0.7 and locked dependencies cached locally.
Run sequentially with fresh work/p19/reader outputs. The build scripts
retain the existing release profiles and use at most three jobs.
No captured or probe executable runs.

```sh
p=research/work-items/RE-001-node115-heartbeat-config
for run in target repeat; do
  bash "$p/build.sh" "$run"
  bash "$p/write.sh" "$run"
  python3 -B "$p/check.py" "work/p19/reader/$run" >"work/p19/$run.log"
  diff -u "$p/offline.log" "work/p19/$run.log"
done
python3 -B "$p/census.py"
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B "$p/routes.py" >work/p19/routes.log
diff -u "$p/routes.log" work/p19/routes.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

The bool and optional quorum probes miss 0x50dad90 and 0x50db0f0.
In addition to the String control, the heartbeat serializers and
inner decoders differ in extent. The sequence visitor measures 408
versus 472 bytes and the MessagePack decoder 2031 versus 2032.
All nine pairs are retained in full. This comparison does not
supersede the prior JSON writer. Other builds already cover 0x4b64f60 and 0x4788360.
Next resolve the value type flowing from 0x5a96140 and the
MessagePack bool write in 0x5a72a20.
