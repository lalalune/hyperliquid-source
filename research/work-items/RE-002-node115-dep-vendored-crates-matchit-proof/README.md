# RE-002 #3929 — matchit parameter insertion in node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Static analysis only.

## Evidence

The vendor inventory names error.rs, tree.rs and params.rs without a version.
Build provenance gives three occurrences starting at file offset 0x4334fa.
The ELF has 57 RELATIVE-backed path/length/line/column records for these
paths. The caller FDE [0x14658a0,0x14662e3) has eight tree locations and
error.rs 108:22. Three RIP-indirect calls at 0x1465b16, 0x1465d74 and
0x14660c6 use slot 0x64dfd28 with RELATIVE addend 0x4755340.
The callee references params.rs 136:17 in its bounds failure block.

These observations support Node::at calling Params::push. In published
matchit 0.7.3 the only three params.push sites in tree.rs are lines 423,
448 and 493, all present in that caller. No individual call-to-line assignment
or upper-layer route ownership is assumed. This extends the earlier
matchit-route-wildcard and rust-matchit-router-bindings packets beyond
wildcard scanning, InsertError display and ParamsIter::next.

## Full push comparison

The cached crates.io archive (MIT AND BSD-3-Clause) is pinned in verify.py
and offline.log. Rust 1.95.0 with -O, edition 2021, no features produces
393 bytes versus the 391-byte FDE [0x4755340,0x47554c7). Exploratory
opt-level 2 builds produced 378 bytes with both abort and unwind.
The verifier checks these half-open offsets for the -O build.

| Object | Target relative to 0x4755340 | Interpretation |
| --- | --- | --- |
| 0..f0 | 0..f0 | Tag dispatch, inline insertion and vector capacity test |
| f0..f2 | f0..f2 | JE grow becomes JNE append |
| 11e..131 | f2..105 | Grow when length equals capacity |
| 131..133 | absent | Jump back to append becomes fallthrough |
| f2..11e | 105..131 | Append 32-byte pair and increment length |
| 133..189 | 131..187 | Spill three inline entries or fail bounds check |

361 mapped bytes agree literally. The two near branch displacements at
object +3d and +43 are checked by destination. The short condition and
removed jump are checked separately. Five four-byte object relocations
are excluded from literal comparison and checked against linked operands
in order. The grow slot resolves to 0x4754090, direct drain and drop calls
land at 0x4755110 and 0x4754fe0, the location is 0x64959f8 and the bounds
slot resolves to 0x1680cbf. Helper names are inferred from object symbols.
Their bodies and loaded behavior remain unproven. The layout difference
does not identify a local fork. Production lockfile, flags, private edits,
exact version and runtime reachability remain open. No exact byte window
or gate proposed.

## Replay from repository root

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-matchit-proof
python3 -B "$P/verify.py" ~/.cargo/registry/cache/*/matchit-0.7.3.crate >work/matchit-replay.log
diff -u "$P/offline.log" work/matchit-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier uses readelf -wf and full linear Capstone decoding for both
FDEs. It flips one bit each in the target inline limit, growth condition
and growth slot displacement in memory after digest verification.
All three must fail comparison. The source archive is extracted under work/
and compiled only. No captured code runs.

make doctor passed. make verify verified 39 imports then stopped on
RE-008-i3926-consensus-ownership-tree-next-binding/iterator.rs. Boat's
interrupted checkout update left that unrelated file empty. The origin/main
blob hashes to the expected c3f513f4ce894aa2ad4af62061fe12b44079264434c8cf285270707742d640cf.
This is a checkout failure, not evidence of a main failure.
