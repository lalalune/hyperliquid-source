# RE-007 node 115: UserState JSON reader 0x1e5b990

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component risk (perpetual positions of one user), from the foundation-7 queue.

Status: **one window matched, relocation-qualified (5,959 bytes, 5,557 raw-equal).** The complete `.text` FDE
`0x1e5b990..0x1e5d0d7` equals the post-ThinLTO bytes of the harness outside 108 relocation fields. No behavior or identity gate
is claimed.

## Observations

- The function is `<&mut serde_json::Deserializer<StrRead>>::deserialize_struct` with the visitor's `visit_map` and `visit_seq`
  inlined. A one-byte key selects one of 50 cells of the table at `0x5cffe8`: `u`, `p`, `D`, `l`, `S`, `r`; other keys are skipped.
  The visitor's `expecting` writes `struct UserState` (`0x2773ed0`).
- When `l` is absent the function stores `0xf6401a` and two zero words. That is chrono's packed date for 1970-01-01 with a zero time,
  the default of the node's `Time`. A zero first word marks the absent field while reading, so the field has no
  separate `Option` tag.
- The panic Locations are serde_json `read.rs:570:9`, `de.rs:1838:17` and `de.rs:1849:17`.
- Operands: 86 fields are `equal`, including the jump table and six Locations that agree in crate, file, line and column (the build
  path prefix differs). 22 are `registered` calls: `0x1d75420` (15), `0x2d8ddd0`, `0x1e3e040`, `0x25df3b0` (2 each) and `0x5c56b60` (1).
  Those destinations are registered windows, but this harness compiles other bodies for them and does not reproduce them.
- Controls: 328 one-bit changes and a one-byte shift of the target are rejected.

## Inferences

- `l` is `#[serde(default)] l: Time`. The earlier state model had `Option<Time>`; with it the function is 5,942 bytes and stores
  a zero tag instead of the epoch (first row below). Other packets that copy that model may need the same change.
- The Rust type is called `UserState`. With `struct PerpUserState` and a serde rename, serde's `expecting` text names the Rust
  identifier and the visitor's `expecting` body differs by its length byte.
- The Locations agree with the retained serde_json 1.0.149 to 1.0.152 range of
  [RE-001-i11387-r6w13-crate-version-join](../RE-001-i11387-r6w13-crate-version-join/). This harness uses 1.0.152; 1.0.154 gives the same function bytes
  but line 597 in `read.rs`.
- Twelve codegen units is a fitted build parameter, not evidence for the node's own setting.

## Negative results

| Build | Size of this reader |
| --- | ---: |
| 12 units, `l: Option<Time>` | 5,942 |
| 16 units, `l: Option<Time>` | 6,774 |
| 12 units, `l: Time` | 5,959, equal |

## Method and reproduction

[harness](harness) is a copy of the state model of [RE-011-i3917-bridge2-json-reader](../RE-011-i3917-bridge2-json-reader/) (first written for
RE-010-alt-trading-state-json-decoders). Changes: `l: Time`, the four `UserState` records keep that Rust name in their own modules, and
serde_json is 1.0.152 from the registry. Linux x86-64, rustc 1.95.0, cached crates. Objects are compared statically; nothing is run.

```sh
p=research/work-items/RE-007-node115-user-state-json
t=research/work-items/RE-010-node115-ledger-delta-json/packet.py
bash $p/build.sh work/user-state
python3 -B $t $p --rebuild --objects work/user-state/objects
python3 -B $t $p --check | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The second copies of these readers (the band at `0x40...`), the bodies behind the 22 registered calls in this build, and the
meaning of `l`.
