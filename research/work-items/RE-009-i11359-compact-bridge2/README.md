# RE-009 · #11359 · Read all fifteen Bridge2 fields and five nested tracker layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 8 (+0xba0), 0x44e7090, requires fifteen children. The offsets
in staging order are +24,+352,+96,+448,+384,+472,+128,+184,+416,
+240,+296,+456,+464,+484,+0. check.py verifies the table constructor,
descriptors, ring strides and nested projections on the pinned ELF.

The five tracker fields share a string at +0 and a map at +24. The
first header visits two double bit patterns and a unit. The other
headers use 0x430a290 and 0x430a2b0, which construct and visit a
zero-length branch. This is the same behavior documented for
[the VTG empty header](../RE-009-node115-rmp-vtg-empty-root/README.md).
Its tree representation is a nested empty vector. A visited unit
instead contributes a leaf hashing zero input bytes.

| child | outer stride | tag offset in row | inner stride | two member layouts |
| ---: | ---: | ---: | ---: | --- |
| 0 | 136 | 64 | 96 | 32-byte set, 20-byte set |
| 6 | 104 | 32 | 96 | 32-byte key plus 72-byte record, 72-byte record |
| 7 | 104 | 64 | 96 | 32-byte set, zero-sized pair |
| 9 | 48 | 40 | 64 | 32-byte key plus 72-byte record, 72-byte record |
| 10 | 48 | 40 | 64 | 32-byte set, zero-sized pair |

For the zero-sized pair 0x3c6a700 decrements the number of remaining
visits without advancing its pointer. Both unit visitors initialize
empty-input leaves on any positive visit count. The 72-byte record
only contributes bytes 0..32, 32..64 and 64. The common five-field
value uses the six-way signed table at 0x7d018c and stages the selected
index through a nested qword. The optional pair at +0 uses two quantity
children followed by a separate presence word.

The first test compares all fifteen children, a wrapped queue, optional
times, every six-way tag and five short allocations. The second exercises
both enum paths of all five populated trackers and all member projections.
Unknown tags, unavailable backing and nonempty tree arms stay unavailable.
The reader projects materialized storage in visit order. It does not
reconstruct comparators, verify signatures or perform any bridge operation.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-bridge2
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
