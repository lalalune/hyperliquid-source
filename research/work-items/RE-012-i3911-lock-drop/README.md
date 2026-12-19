# RE-012 #3911 · Cleanup after replacing lock tracking

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1dbda9dbdd. Static only. Addresses are ELF VAs with exclusive ends.

## Question and observations

The [tracking builder](../RE-012-node115-rw-tracking-ctor/README.md)
left the destructor of its entire 0xb28-byte lock open. Can the same
Rust type explain both replacement of the optional field and the order
of cleanup if replacement unwinds?

At 0x567bd30 the builder calls 0x5626340. The latter first passes
+0x6a8 to 0x5628d20, conditionally frees the buffer with capacity at
+0x10 and pointer at +0x18, passes +0x130 through slot 0x64e1088
to 0x15516f0, then passes +0x158 and +0x400 to 0x5620af0 in order.
It compares the word at +0x128 with 1,000,000,000. Equality exits.
Otherwise it conditionally deallocates the 48-byte-bucket table
(+0xe0/+0xe8) and tail jumps with +0x30 to 0x5635ef0.

The first four protected calls have distinct landing pads at function
offsets 0xc3, 0xbe, 0xb9 and 0xb4. They skip the field whose drop
unwound. The shared suffix passes +0x28 to 0x5643bf0 and resumes
unwinding. An unwind in that cleanup reaches the terminate pad at
+0x114. The [raw records](records.json) retain both FDEs, all seven
call-site ranges, the 44 bytes through the LSDA type-table base,
both function bodies, every linked relocation and resolved operand.
They also include the corresponding builder, constructor, optional
drop and the unequal direct helper bodies.

## Rebuild and controls

The [probe](lock.rs) reuses the earlier builder's locked Cargo workspace,
Tracking type, hashbrown 0.15.4, parking_lot mutex, stream and clock
boundaries. The new type declares the state before the name, followed
by a [cross-crate field](guard.rs), two fields with the same destructor
and finally the optional tracking. Offsets are compile-time assertions.
The name and tracking use Rust drop glue. The other calls use opaque
unwindable stand-ins. They model the call boundary only. Field names,
bool niches and grouping the leading 16 bytes with the name are layout
hypotheses. The bytes do not identify the two observers' respective modes.

| FDE | Bytes | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x5626340..0x562645a | 282 | 240 | 226/226 | 14 |
| 0x567bc40..0x567bd43 | 259 | 230 | 223/223 | 9 |
| 0x4771dc0..0x4771f65 | 421 | 359 | 353/353 | 17 |
| 0x5643bf0..0x5643c51 | 97 | 92 | 89/89 | 2 |

Only the first row is new. The other three are already registered.
In particular the foundation A97 instance at 0x5643bf0 can be reproduced
as the drop of this exact Option<Tracking>. The builder calls this link's
constructor and whole-lock drop, and the latter calls this link's
optional drop. Both drops share the same deallocator and stream cleanup.

[Comparison](compare_drop.py) checks the digest, exact FDE and compiler
symbol sizes, four-byte fields from linked .rela.text (PC32, PLT32,
GOTPCREL), destination sharing, template, empty table and PLT import.
CFI instructions agree excluding trailing zero padding. FDE addresses,
CIE links and LSDA displacements vary. No helper equality is assumed.
Swapping state and header declaration order keeps all offsets and size
assertions valid but yields a 261-byte drop. The comparator also rejects
each single low-bit mutation across all 282 target bytes, including the
56 field bytes by operand checks, plus shortened, extended and shifted
bodies. An earlier layout without the header grouping put the name at
zero and produced 275 bytes with different helper signatures.

## Reproduction

Use Linux x86-64, rustc 1.95.0 and the existing offline dependencies.
The build uses ThinLTO, release optimization, overflow checks except for
hashbrown, 48 model codegen units and tikv-jemallocator 0.6.0.
The scripts never execute the probe or the node. Use fresh output paths.

```sh
d=research/work-items/RE-012-i3911-lock-drop
bash "$d/build.sh" work/i85/lock1
bash "$d/build.sh" work/i85/lock2
python3 -B "$d/compare_drop.py" work/i85/lock1 work/i85/lock2
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The [log](offline.log) covers both builds. Pass --write to regenerate
the packet bytes and --register to replay the transport shard registration
through the existing channel-forwarder registration routine.

## Limits

The 20-byte state, guard and observer boundaries differ from native
169, 1790 and 414 bytes. Stream drop is 144 versus 161. Their nested
calls, concrete types, allocator internals, CIE personality and whole
image placement remain open. This closes one comparison in the transport
[inventory](../RE-012-node115-transport-function-inventory/README.md).
It does not establish unique original source, exhaustive references or
component identity.
