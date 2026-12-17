# RE-009 · #11359 · Recover compact funding error guard slot 11

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [static check](../RE-009-node115-rmp-funding-error-guard/verify.py)
binds the 32-byte compact field at +0x4200 to 0x15b4950. That ELF
visitor and 0x14bbf10 supply three children. First the eight duration
bytes pass through 0x1419900. The successful appender copies the
binary64 bits directly at 0x141992e. No numeric conversion is applied.

Next come the two clocks at +0x4208 and +0x4214. The option test at
0x15d1553 uses the entire first dword independently for each clock.
A zero date omits child 0 and leaves a qword-zero leaf at child 1.
A nonzero date produces child 0 using the [recovered Time visitor](../RE-009-i11359-compact-times/README.md)
and a qword-one leaf at child 1. Testing the date precedes ignoring
the four flag bits during time conversion.

The [Rust visitor](../../../src/hl-node/src/checkpoint_root/funding_error.rs)
adds a twenty-second compact position. Tests compare all four presence
combinations, including a present Unix epoch and poisoned inactive
payloads, using retained signed-zero and marker digests. Toggling
each first-word bit distinguishes every present case from absence.
These observations do not establish producer validity for arbitrary
clock words, duration bits or replay transitions.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-funding-error
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-funding-error-guard python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
