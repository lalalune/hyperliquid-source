# RE-009 · #11359 · Recover the 26 c_staking children and their nested histories

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 10 starts at compact Exchange +0xd88. The 864-byte field's visitor
0x3d26c30 sends 26 children in this order. Names within c_staking describe
the visible layout. They do not establish business semantics.

| Children | Offsets in field (decimal) | Projection |
| --- | --- | --- |
| 0–3 | 0,728,860,752 | History and current values, address set, byte, address set |
| 4–6 | 208,240,304 | Address to 88-byte record, two nested collections, 32-byte hash to 128-byte record |
| 7–9 | 680,336,152 | Reversed pair, history with address sets, named tracker |
| 10–13 | 424,456,488,136 | Two address-to-time maps, address to address and word, optional quantity |
| 14–18 | 696,520,712,552,584 | Pair, quantities, pair, quantities with optional times, two collections |
| 19–22 | 776,784,808,648 | Quantity, address set, dword set, address to two times and one byte |
| 23–25 | 848,832,840 | Packed time, two independent eight-byte streams |

The [static validator](check.py) checks 98 descriptors, 80 decoded FDEs,
primitive relocations and option constants against the same ELF as the
[slot directory](../RE-009-node115-checkpoint-to-root-slots/README.md).
In particular 0x43086b0 stages the first history at +72, current at +0
and three words at +112, +120, +128. Its last pointer update uses
`sub rdi, -0x80`. The second wrapper at 0x43085b0 stages history at +0,
current at +48 and words at +40, +72, +80. The two snapshot maps have
80- and 32-byte rows respectively.

Twenty map visitors establish strides and separate key and value columns.
The address-to-time and two-time records begin their values at +20.
Other address-keyed records here start at +24. 0x3d38910 selects a
four-entry relative jump table at 0x7b96f4, and 0x3d1dc20 branches on
two cases and a third fallback. Accepting tags 0–2 in that fallback
family is conservative. 0x450f180 uses 4-byte members at node +8, edge
and count at +52/+54 and child pointers from +56. 0x15b3fd0 gives each
such member its own dword and a companion zero qword across two columns.

The tests independently assemble the 26-child tree, wrap a history ring,
descend both edges of a dword set and exercise every map layout, tag and
tracker payload path. They reject short buffers, malformed tags and
trees, invalid UTF-8 and re-used owned IDs. Nonempty tree-backed maps
remain unsupported. Set trees use the supplied parent and child IDs.
The separate synthetic compact fixture now materializes 57 of 59 slots.
Original 13-, 19- and later-slot evidence remains tied to the respective
recorded inputs.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-c-staking
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
