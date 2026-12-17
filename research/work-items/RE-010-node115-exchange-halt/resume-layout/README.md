# RE-010 #3920 · HIP-3 resume set and lazy state layout

DEX registry, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 016ecc764dbf4951b64fbe938efef13ec4246e26.
The [binding replay](../resume-links/) supplies the actual ELF FDEs,
caller xref, removal split, data and GOT targets. This comparison asks
whether one Rust lazy symbol per object can satisfy all three references
to the cell in each caller, while using actual set removal.

## Reproduce

From repository root, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0.
Only independently built test code runs. No captured code is loaded for
execution. No Cargo dependency or production encoder changes.

```sh
p=research/work-items/RE-010-node115-exchange-halt
python3 "$p/resume-links/verify.py" >work/edges.log && diff "$p/resume-links/offline.log" work/edges.log
python3 -B "$p/resume-layout/replay.py" >work/model.log && diff "$p/resume-layout/offline.log" work/model.log
(cd "$p/resume-layout" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
```

## Evidence

[Replay](replay.py) compiles the existing MIT RE-001-i3920-hip3-check-and-subdeployers
ext.rs and hip3_check.rs before and after substituting
`src/node115-hip3-disabled-record/comparison/resume.rs` in scratch space.
The BTreeSet occupies 24 bytes from +0x4c8, reducing opaque trailing
padding by eight. The material change to the caller object is in the
RELA records. The inline state load and slow-path state argument each
need PC32 addend 20 instead of 4. The base address argument stays at -4.
This predicts the observed +24 with LazyLock<String>. String is a layout
hypothesis supported by the build-mode packet cited in resume-links.
The empty initializer is a comparison boundary only.

[Offline output](offline.log) records compiler options, relocation symbols,
unplaced and placed bytes and hashes. Two revised builds agree on bodies
and relocation tuples. Each address uses S+A-P for PC32 and PLT32 and
the GOT slot in place of S for GOTPCREL. No masks, instruction edits or
target bytes as inputs to placement. External addresses are observations
from the same target, so this measures consistency under known bindings.
It does not independently predict linker placement.

| ELF VA range | Raw equal positions | Prior placed | Revised placed |
|---|---:|---:|---:|
| 0x2bee530..0x2bee664 | 248 | 306 | 308 |
| 0x54c9810..0x54c9944 | 253 | 306 | 308 |
| 0x54c9950..0x54c9a84 | 253 | 306 | 308 |

Prior differences were at decimal offsets 144 and 199 in each caller.
All 45 individual addend changes break equality. The Rust test covers
both exchange layouts, three disabled bytes, Main niche bypass, absent
and repeated keys, lazy forcing on first removal, cross-row isolation,
9999/10000/19999 boundaries and the out-of-range panic at 20000.
These are synthetic checks against the static branches. The existing
three encoder contracts also passed separately.

## Limits and controller handoff

Retain the three existing node115-fp-i3920-hip3-check IDs. Attach this
as a conditional comparison only, with zero additional window credit.
The revised helper compiles to 583 bytes against 273 for each removal
callee. The old opaque helper was 44 bytes. No aligned comparison of
those functions. The Rust test uses the real set operation, while the
comparison binds its call to the separate registered alloc bodies.
The error drop, actual initializer, vtables, unwind metadata and caller
integration remain incomplete. No gate requested. Next isolate the
tracking operation into a separate compiler unit and compare its
0x4d2fe70 copy and incoming removal edge.
