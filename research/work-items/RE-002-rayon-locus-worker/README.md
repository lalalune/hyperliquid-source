# RE-002 #3929 #11387 · Why does the Locus zip retain a slot drop?

Foundation / vendored-crates, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d84da27e89. Two new relocation-qualified windows. No gate change.

## Observation

The [Locus dispatcher](../RE-009-node115-locus-root-worker-order)
calls 0x457ccb0 from 0x3ebe48b. The complete .text FDE is
[0x457ccb0,0x457ce66). A group produces 24-byte destination steps
and 16-byte source steps. The worker tests the empty-slot sentinel
0x8000000000000001. Its indirect constructor at +212 uses table +32,
the visit at +174 uses +24. Between construction and installation,
0x457cd8b calls the old-slot destructor 0x41c70d0. The landing path
at 0x457ce4a also installs the new value before unwinding. The visit
compares its return to 4 and the failure path sets the stop byte.

## Compiler comparison

[build.sh](build.sh) uses the locked Rayon 1.10.0 and rayon-core
1.12.1 [join probe](../RE-002-rayon-root-joins) and the same independent
root_dispatch and snapshot_root sources. Only the changes below are
made. No worker source or captured bytes are transplanted.

* The original Sink build produces a 394-byte Folder::consume_iter.
  It matches 0x26e1660 raw and misses the Locus extent.
* [main.rs](main.rs) also retains the child destructor address.
  The 438-byte worker qualifies, but its actual drop measures 252 B
  against 316 B. Address retention is an experimental control. It does
  not prove how the node producer kept the destructor out of line.
* Replacing std::io::Sink with the independent
  [0x798-byte buffered payload model](../RE-009-node115-abci-root-node-drop)
  preserves the qualifying worker and also reproduces its two drop
  targets. The object and linked edges agree. At field +220 the worker
  calls the local drop. Fields +142 and +269 in each drop select the
  same recursive copy. The native counterparts at 0x41c70d0 and
  0x3d95590 qualify with 282 and 281 raw bytes respectively and
  280/280 fixed bytes each. Neither is registered again.

[worker.bin](worker.bin) is the full unplaced layout-build STT_FUNC.
430/438 bytes agree raw and 430/430 outside two four-byte PLT32 fields
at +220 and +434 (addends -4). The latter selects 0x63f0a50. CFI agrees
after trailing zero padding and 24 LSDA bytes agree. The comparator
rejects a one-byte shift, first-byte flip, missing first relocation and
a visit changed to constructor slot +32. [records.json](records.json)
preserves each build's symbols, hashes, fields and target bindings.
The 597-byte 16-CGU bridge misses the native 575-byte caller.
The modeled writer drop is 568 B versus 348 B at 0x41d4490. Actual
visitor identities, writer code, data, linker placement and behavior
remain open. Next compare against the separately compiled
[leaf writer boundary](../RE-009-i3923-abci-root-leaf-drop).

## Split dispatcher and serial worker in the same build

[bridge.py](bridge.py) recompiles the layout probe with the locked
rlibs. With 14 CGUs the complete FDE at 0x3ebe3f0..0x3ebe62f matches
536/575 raw and 535/535 fixed bytes. CFI agrees after trailing zero
padding. Neither side has an LSDA. [bridge.bin](bridge.bin) is the
unplaced object body. Only ten four-byte PC32, PLT32 and GOTPCREL
fields are masked. The two split panics agree on the literal and on
slice/mod.rs line 984 column 40 and vec.rs line 221 column 35.
The 13-CGU control has the same extent and 107 fixed differences.
[bridge.log](bridge.log) gives mode, VA, extent, raw equal, fixed
equal and fixed differences. [bridge.json](bridge.json) includes
the complete control bytes and fields. The CGU choice establishes a
reproducer, leaving the original partition unknown.

The +156 call reaches the same 438-byte worker, with both qualifying
316-byte slot drops in the same build. The +495 call enters the
scheduler at 0x3b91fe0. Its +81 field selects 0x3b8ab50. Both the
join's direct branch at field +496 and its inline job (+731 then +100)
lead back to the same compiled bridge. The join also qualifies. Its
separate registration and the two drops receive no new credit. The
scheduler edge is checked without claiming a scheduler rebuild.
Together the two new windows give 966/1,013 raw, 965/965 fixed and
no fully raw-equal bodies.

## Reproduce

From the repository root with the cached lock, Python 3, pyelftools,
Capstone and rustc 1.95.0. ThinLTO, 16 CGUs plus 14 and 13 for the final crate, release opt-level 3,
overflow checks and save-temps. Two clean builds, five variants each.
Static ELF reads only. No target or probe execution. [offline.log](offline.log)
gives variant, VA, compiled and target sizes, raw and fixed equal bytes,
and checked LSDA length. Unequal sizes skip the comparison.

The `linked` numbers in the records are addresses inside the linked probe and
follow the link host. They were recorded again on 2026-12-22 on another host;
bodies, relocations and comparison logs did not change.

```sh
p=research/work-items/RE-002-rayon-locus-worker
bash "$p/build.sh" work/locus-a work/locus-b
python3 "$p/worker.py" work/locus-a work/locus-b
python3 "$p/bridge.py" work/locus-a work/locus-b
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial recording uses `--write` on worker.py and bridge.py and `--apply` on
register.py followed by `make catalogue`.
