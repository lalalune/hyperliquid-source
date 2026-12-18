# RE-009 · #11359 · Join compact VTG tracker records to the 80 mapped P variants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations and joins

The [empty tracker](../RE-009-node115-rmp-vtg-empty-root/README.md) binds
slot 32 to Exchange +0x3d40 and the length-prefixed name, zero-width
branch and records map. The [record layout](../RE-009-node115-vtg-record-root/README.md)
places a candidate at each 0x110-byte record's base and its 0x130-stride
entry map at +0xf0. Each entry contains a P key and two sets, one of
32-byte members and one of 20-byte members.

At 0x532e645 the dword 0x86 denotes no candidate. The present arm
dispatches using a whole qword instead. The [P arm table](../RE-009-node115-vtg-p-variants/README.md)
separates field order from byte order. For example the first address
of variant 0x19 starts at +9 and the second field is the byte at +8.
The projected fields include byte strings, optional fields and two
kinds of byte-string map. They use the existing typed VTG visitors.

The static checker rederives all 114 arms, 81 record and slot
instructions and seven collection bodies. It reuses the previously
recorded traversal results for descriptor classification, with
fresh static checks of the ring methods. It never invokes an emulator
or runs the captured target.

## Tests and boundaries

The tests pack fields using the verified arm offsets independently
of the decoder. They rotate backing arrays, poison unused words and
compare serialized nodes and subtree digests with preserved oracles.
There are 15 complete slot controls from the record packet, seven
complete controls with P payloads and 119 candidate stream controls
covering all 80 mapped variants. The remaining 34 variants, invalid
tags, truncated records and missing secondary maps are explicit
negative controls.

The tracker allocation reader shared with slots 56 and 57 supports
nonempty rings, with disjoint borrowed buffers and checked bounds.
A nonempty tracker tree or unsupported P layout leaves the enclosing
slot missing. Empty inputs use the visitor's actual child shape.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-vtg
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-vtg-empty-root python3 -B -c 'import verify; verify.native()'
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
