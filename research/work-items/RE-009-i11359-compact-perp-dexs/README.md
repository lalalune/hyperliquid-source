# RE-009 · #11359 · Decode the four perpetual DEX children and nested 512-byte records

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 1 (+0x3ac0) jumps through 0x4307630 to 0x3d689f0. Elements
are 512 bytes. Visitor 0x43071c0 stages the following four children.

* +0, 0x3d681f0. Each DEX contributes a length to the vector of
  288-byte books. The separate 0x39176d0 visitor has the same eight
  offsets as [spot books](../RE-009-i11359-compact-spot-books/README.md).
  Its side array explicitly stages two 0x39178d0 receivers. Each
  descends child zero to the map at 0x3c59520. The six level children
  at 0x44ea860, dense indices, time queue and account map were joined
  separately before sharing the book projection.
* +24, 0x44e8d30. Nine children visit a qword-to-vector map, a dense
  quantity table, a double, a quantity, a qword set, one byte and
  three dense qword tables. The four tables use the same 24-byte
  member offsets +8,+16 and require their +16,+48 counts to agree.
* +392, 0x392b710. A 40-byte event vector and two address maps. Their
  inner maps have 112-byte and 96-byte rows. Both contain a 40-byte
  value visited by 0x392ca30, with raw bytes +32,+33, nested qword
  tag from +34, and a nonzero quantity option at +24.
* +480, 0x3c50a40. The 120-byte rows carry a qword key and 112-byte
  value. It visits a time, two strings, an optional string and a
  vector of strings. The capacity 1<<63 marks absence.

The test constructs a populated DEX followed by an empty one and
checks each DEX count stream. It compares one shared book value to
the independently tested slot 2 projection and builds the remaining
expected streams separately. It checks 21 short buffers, all dense
count mismatches, bad tags, an absent string and unsupported shapes.
Only ring maps, single-leaf qword sets and the bounded book subset
are admitted. Nonempty 272-byte book histories and 224-byte inner
account records remain missing. The names used here describe observed
layouts and do not establish application-level semantics.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-perp-dexs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
