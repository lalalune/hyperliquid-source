# RE-009 · #11359 · Recover five compact agent tables and nested timed members

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 3 (+0x3af0) uses 0x3d25960. Five consecutive 72-byte tables stage
keys, values and reported length for 0x41adc70. Each uses the dense
prefix at pointer +8 with +16 entries, and +48 as the count child.
The reader requires equal counts, like the adjacent [slot 6](../RE-009-i11359-compact-sub-account-tracker/README.md).

| visitor | stride | key offset | value |
| --- | ---: | ---: | --- |
| 0x46a4670 | 64 | 40 | optional time and address at +0,+12 |
| 0x46a39a0 | 56 | 32 | vector at +0 of named and timed addresses |
| 0x46a3710 | 48 | 8 | address at +28 |
| 0x46a2510 | 64 | 40 | qword queue at +0 |
| 0x46a27a0 | 56 | 32 | set at +8 of address and time pairs |

The clock option 0x4513370 tests only the first dword. A missing clock
omits the payload and still writes a zero tag. The named vector's 56-byte
elements stage a length-prefixed string, option and address at +0,+24,+36.
The queue's two slices wrap at the recorded capacity. The last set uses
the [32-byte tree layout](../RE-009-i11359-compact-staking-root/README.md)
with a different member visitor 0x41d6740, splitting +0 and +20.

The focused test constructs all five populated tables with both clock
tags, an empty name, a wrapped queue and two set members. It independently
builds the expected child streams and checks nine short allocations and
all five count discrepancies. Only caller-supplied, internally consistent
storage is supported. Tree structure checks do not establish the native
key comparator or reconstruct the table's unused hash index.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-agent-tracker
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
