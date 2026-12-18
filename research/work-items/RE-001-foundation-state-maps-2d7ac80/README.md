# RE-001 #3906 foundation — JSON map readers in MultiSigTracker and ValueState

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 6c7e8e3fb0 plus the empty enum from
RE-001-foundation-empty-2de2820. Can the two remaining readers in this
range in RE-001-node115-foundation-small-map-json-wave4 be distinguished
by their callers and rebuilt from Rust?

| ELF VA interval | .eh_frame FDE | bytes | raw equal | RELA fields | equal outside fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [0x2d7ac80, 0x2d7b392) | 0x119f69c | 1810 | 1648 | 42 | 1642 | 104 |
| [0x2d7b3a0, 0x2d7bb86) | 0x119f6e8 | 2022 | 1857 | 43 | 1850 | 92 |

Two distinct complete .text FDEs, both relocation-qualified, zero raw
matches and zero unmatched among these two. The 14 intervening bytes
are excluded. Only the two foundation map readers are registered.
No helper, caller, duplicate or gate credit.

## Observations and interpretation

Calls at 0x1e59217 and 0x1e5931b in 0x1e58fa0 reach 0x2d7ac80.
This caller loads user_to_multi_sig_signers and a length-delimited
description of MultiSigTracker. The sequence path runs through
0x281a470 and 0x1dca800 to 0x1ee08e0. That function loads
authorizedUsers, threshold and the description of MultiSigSigners.
See the checked call and string addresses with instruction bytes
in offline.log. Both visitors reference the same 13-byte duplicate
key error and call 0x2da74d0. At +0x4d through +0x74 that constructor
compares 16 bytes and four more at +0x10 in adjacent 56-byte rows.
In the sequence visitor the first pointer of the nested tree is
read at row +0x18, and +0x206 calls 0x2447f90 in the cleanup loop.

This supports the set and word layout proposed in
RE-001-node115-state-json-readers/harness/l/src/agents.rs. The model
uses a 20-byte key and a 32-byte value containing a BTreeSet of those
keys and a usize. Its tuple decoder stands in for the record.
It does not reproduce the key encoding or named-field visitor.
Keeping both consuming iterator directions live changes code generation.
Without keep.rs the same reader is 1801 bytes. Four plain words
and a nested SmallMap with a u64 value produce 1735 and 1801 bytes
respectively at the same row stride.

Calls at 0x1f45c2a and 0x1f45f9c in 0x1f45980 reach 0x2d7b3a0.
That caller loads the ValueState description and the names vks
and hvs. In the reader the sequence arm calls 0x1dc5600, and
the object arm calls 0x2796400. Both helpers call 0x2831760,
the same enum decoder as in RE-001-foundation-empty-2de2820.
Empty input constructs a ring with capacity zero and pointer 8
at +0x2f4 through +0x30e on the sequence path. The free at +0x40f
uses capacity times 72 via a shift by three and a factor of nine.

An empty key enum and nine u64 words reproduce the reader. The value
layout is a size and alignment witness. No successful nonempty row
is expected with this key. The particular field, nominal key and value
types remain unresolved. Eight words instead give 2014 bytes and
a unit key with nine words gives 1739. Four codegen units instead
of sixteen give 2103 with the original model.

## Comparison and gaps

census.py adapts the empty-key packet, the RE-002-node115-elf-json-small-map
matcher and the composite rows comparator. Each independent directory
contributes its whole post-ThinLTO m_0 FUNC. Only actual four-byte
PC32, PLT32 or GOTPCREL fields with addend -4 are excluded. The decoded
instructions, destinations, dynamic free slot, resume PLT entry,
33 switch offsets per reader, visitor vtable size, alignment and first
method (0x2772ff0) are checked. Shortening or extending either target
by one byte and flipping the low bit at each byte, including fields,
all fail. Both LSDA byte arrays agree. CFI comparison excludes link
fields and trailing zero padding, with the CIE personality slot
checked separately. census.json preserves models, hashes, controls,
fields, destination VAs and unwind bytes. bodies.bin contains compiled
text in table order.

Each reader references a local result drop four times. The compiled
190- and 173-byte instances match 0x2de5c90 and 0x2de6980 outside
their fields. Both target drops already have registry entries.
The 209-byte io error cleanup, 139-byte nested tree drop at 0x246e3a0,
538-byte sequence helper at 0x1dc5600 and 285-byte enum decoder also
have matches outside fields. These partial checks leave recursive
bindings and helper unwind open.

For MultiSigTracker the two visitors have 575 vs 838 and 900 vs 950
bytes, and the ring destructor has 1917 vs 632. For ValueState
the 253-byte object visitor differs at +0x23 and +0x24 outside
fields. The object branches to +0x2d for a byte unequal to 1.
The target branches there for a byte equal to 0. They agree on
0 and 1 but diverge on 2. The comparison rejects this difference.
The 845-byte tree drop differs at 14 bytes and shrink_to
has 371 vs 362. Both readers have error helpers of 207 vs 102
and 207 vs 71 bytes. Four de.rs panic locations per reader agree
by filename, line and column. The read.rs location is 597:9 in
both builds versus 570:9 at 0x64528a0. Full vtables, source paths,
link placement and whole-ELF identity remain open. Next isolate
the inlining of the nested tree cleanup at 0x281a470.

## Reproduction

From the repository root on Linux x86-64 use fresh directories.
build.sh specializes the wave4 harness and its Cargo.lock using
the vendored dependencies, the RE-002 small_map crate and the
RE-001-foundation-entry-2dba5e0 allocator model. Cargo runs
offline with rustc 1.95.0, ThinLTO, overflow checks, three jobs and
a no-op linker. No captured binary or probe is executed. Tool
versions and the target digest are in offline.log.

```sh
p=research/work-items/RE-001-foundation-state-maps-2d7ac80
for item in a:members b:members c:control x:wide y:wide z:four; do
    bash "$p/build.sh" "work/state-${item%:*}" "${item#*:}"
done
python3 -B "$p/census.py" work/state-{a,b,c,x,y,z} >work/state.log
cmp "$p/offline.log" work/state.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for r in 2d7ac80:2d7b392 2d7b3a0:2d7bb86 281a470:281a7b6 2da74d0:2da77b2 2796400:27964fd; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

For initial generation append --write to the census and registration
commands, then run make catalogue. Use Python with assertions enabled.
