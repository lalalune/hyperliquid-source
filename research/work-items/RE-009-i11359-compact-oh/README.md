# RE-009 · #11359 · Decode the compact OH payload through the nested triple visitor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [prior projection](../RE-009-node115-rmp-oh-time-stream/README.md)
binds the time and count streams of slot 52 to Exchange +0x3d78.
The nested child [52,0,1] was previously opaque. These additional
checks follow the visitor into the complete payload and bind its
field offsets, descriptor sizes and destinations to native FDEs.

## Observations

* The outer loop at 0x57b9ea0 walks a 40-byte deque. Each row at
  0x4e1a9b0 sends the packed time and the vector at +16 separately.
  The vector visitor 0x3d6b420 reads its buffer ID at +8, length
  at +16 and advances by 96. Its second child accumulates each
  outer row's vector length, even zero.
* 0x3d3eaf0 stages offsets 0, 32 and 64 against descriptor 0x647acd8.
  Each group of three goes into child 0. Child 1 receives a single
  LE64(3) per 96-byte element.
* 0x391baa0 visits the packed clock at +16 before the two raw words
  at +0 and +8. Both words reach 0x141b3c0 inside their own branches.
  The no-write siblings are initialized and receive no data.

## Checks and limits

The test uses a wrapped outer buffer with vector lengths 1, 0 and 2,
nine distinct inner times before the Unix epoch, independent raw
words and poisoned padding. It checks every nested stream, both
levels of lengths, the fixed triple markers, omission for empty
collections and truncated or missing later payloads. Zero-length
vectors need no data. Allocation IDs are opaque and scoped to a
fixture. These offsets and shapes do not establish the business
meaning of the history or its two raw words.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-oh
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-oh-time-stream python3 -B -c 'import verify; verify.native()'
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
