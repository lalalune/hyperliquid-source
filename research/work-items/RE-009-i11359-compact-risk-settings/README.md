# RE-009 · #11359 · Decode compact cooldown and HIP-3 limit subtrees

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [risk verifier](../RE-009-node115-rmp-risk-settings-root/verify.py)
pins the two settings fields at +0x37e0 and +0x41a8. The direct check
and a separate disassembly of ELF VA 0x4d3f5d3 show the cooldown raw
visitor compares the low dword to one. The upper four bytes do not
participate even though a checkpoint writer reads an entire word.
When present, the double at +0x37e8 hashes all eight bytes as child 0.
Child 1 always hashes the little-endian tag qword. Tests distinguish
signed zeros, absence, poisoned inactive storage and changes in each
byte of the low tag. These are visitor controls, without producer
validity claims for noncanonical tags.

At 0x44e7560 the limit visitor passes the six fields in offset order
8, 16, 24, 32, 0, 40 to 0x41ade90. Four cap words come first, followed
by daily price range and maximum users. The [integrated reader](../../../src/hl-node/src/checkpoint_root/risk_settings.rs)
keeps this permutation, matching the six fixed independent BLAKE3
word vectors. Each of the 384 input bits is perturbed separately and
must affect only the corresponding child. The 48 bytes previously
unavailable between guards 33 and 43 now change precisely slot 42.
The guard regression checks this stronger localization explicitly.
The compact report now exposes 26 positions, with no enforcement
or update policy inferred from the stored values.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-risk-settings
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-risk-settings-root python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
