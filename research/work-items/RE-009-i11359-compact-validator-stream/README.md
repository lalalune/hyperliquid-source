# RE-009 · #11359 · Recover the compact validator L1 stream tracker subtree

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 48 binds Exchange +0x37f0 to a single-child visitor at
0x3b84a10. Its child 0x364d040 visits three groups. These use
the 64 bytes starting at that offset. This does not bound the
surrounding storage or assign semantics to bytes outside it.

| Path under 48 | Source relative to +0x37f0 |
|---|---|
| 0.0 | Ordered Address map at +16 |
| 0.1 | Optional eight-byte scalar at +0 |
| 0.2 | BucketGuard at +48 |

## Observation

The raw map visitor 0x3c5d130 matches the two-span template with
48-byte rows, a 20-byte key and a value at +24. The alternate
cursor 0x37c3960 agrees with the [slot 19 cursor](../RE-009-i11359-compact-map-trees/README.md)
through its normal return at offset 0x1e9 after making jump targets
relative to each function. The error paths are excluded.

The value visitor 0x364cba0 emits the packed clock at value +8
before the preceding raw word. The separate option 0x4514cf0
selects its payload at +8 only when its first dword equals 1.
The stored marker qwords come from the same descriptors as other
#115 options. Guard 0x46f4560 visits the trailing word first.
The checker follows its two different writer slots, 0x64df530
and 0x64df5d0, to 0x14199b0 and 0x141b3c0 respectively.

## Controls

The expected subtree checks negative zero in the optional scalar,
reversed physical order of both clocks and guard, a wrapped ring,
an equivalent tree and a poisoned unvisited entry. Absent scalar
storage and an empty map preserve their marker and count positions.
A missing tree or noncanonical dword tag leaves the tracker
unavailable. The packed values are synthetic visitor inputs.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-validator-stream
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
