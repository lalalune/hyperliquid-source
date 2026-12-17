# RE-009 · #11359 · Reconstruct the four compact HIL groups in slot 51

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The ELF verifier](../RE-009-node115-rmp-hil-root/verify.py) binds
compact +0x3830 to slot 51. At 0x44f3030 the visitor sends four
singleton groups to 0x41ad9a0. The mode byte at +0x20 goes through
0x44ebe70 to a nested qword leaf at index zero. Direct disassembly
at 0x44ebe75 shows the zero branch, comparison with one and the
remaining arm. They yield words 0, 1 and 2 respectively.

At 0x4514d77, the half-life visitor compares the low tag dword
with one. Equality adds the binary64 bits at +8 as child zero.
Child one always carries a little-endian marker qword. Maximum
slippage at +0x10 and maximum depositors at +0x18 both use their
full eight-byte representations. No numeric conversions are applied.

[The visitor](../../../src/hl-node/src/checkpoint_root/hil.rs)
increases compact coverage to 27 available positions. The regression
checks 256 mode-byte patterns crossed with three low-dword tags,
signed-zero half-life, poisoned inactive bytes, maximum unsigned
depositors and padding changes. Noncanonical input patterns check
branch selection only. Mode validity and business rules are separate.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-hil
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-hil-root python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
