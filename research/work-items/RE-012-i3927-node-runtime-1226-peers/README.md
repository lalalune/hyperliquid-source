# RE-012 #3927: publisher, vote filter, vote tracker entry and signer fold of node #115

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which Rust sources compile to these four functions, whose behaviour earlier packets had described?

## Result

| Start | Bytes | Raw equal | Fields | Component | Function |
|---|---:|---:|---:|---|---|
| 0x4dfe550 | 374 | 334 | 10 | node-runtime | constructor of the execution publisher |
| 0x561b550 | 767 | 751 | 5 | node-runtime | closure: owner whose vote signature recovers to its registered signer |
| 0x2cc00c0 | 525 | 478 | 12 | consensus | vote tracker entry |
| 0x543d2b0 | 526 | 496 | 8 | node-runtime | `Map::fold`: inserts each key of an owned `L1Map<Address, u64>` into a set |

Four complete `.eh_frame` functions, 2,192 bytes. Lengths are equal and every differing byte lies in a relocation
field. Unwind programs and exception tables are identical. 0x543d2b0 is library code for a type of the node and is
registered with dependency `rust-core`.

The behaviour comes from RE-012-node115-gossip-ip-refresh, -gossip-map-quorum, -gossip-signer-set-fold and
RE-008-node115-vote-signature-tracker. New here are sources that compile to the target.

Component of 0x2cc00c0: its only caller, 0x2e098e0, is consensus code and passes a caller `Location` in
`node/src/consensus/state.rs`; the RE-008 packet also says `consensus`. The function has no location of its own. The
node-runtime inventory lists it. The other three also have no location of their own and keep their inventory's component.

## Observations

* 0x4dfe550: the observer is `Observer::new(None, "execution_sender", 0.01)`; the refresh interval is 30 seconds with
  no previous refresh. The mode enum is built with its validator variant.
* 0x561b550: height and hash form a message that is bound to a variable before it is hashed; a mismatch builds error
  tag 302, which is dropped at once.
* 0x2cc00c0: `round` is destructured first. A round below the floor only reads the lazily built text at 0x64f01c0.
  After a decision, and only if the vote carries a round to keep from, the rows below it are pruned with fraction
  (1, 3) and the floor rises to it.

## Operands

`verify.py` resolves each relocation field in #115 and requires the address bound to its symbol in
[cases.json](cases.json). The bindings were read from #115: they show where the node points, not that our callee is
the same function. Constants referenced directly (the observer name and 0.01) are equal by content.

Compiled counterparts of these destinations differ or are not compared:

| Destination | Used by | State |
|---|---|---|
| 0x1548bb0 `Observer::new` | 0x4dfe550 | stand-in |
| 0x5a8da20, 0x5a8ca60, 0x5a8b840 `Arc::drop_slow` | 0x4dfe550 | stand-in payloads of the same allocation sizes as in the node (0x730, 0x730, 0x2f0); 101 bytes against 903, 847 and 150. The check accepts any of the three at each of the three calls |
| 0x4de6f50 drop of the sender | 0x4dfe550 | differs, 238 against 225 bytes |
| 0x38d2920 `rmp_blake3`, 0x1536a90 recovery | 0x561b550 | stand-in |
| 0x5630000 error drop | 0x561b550 | differs, 842 against 294 bytes. The error type is a stand-in: its size, the tags 126 and 302 and the tags with a payload are read from the node, most payload types are not modelled |
| 0x28b1ab0 vote count, 0x28ad910 prune | 0x2cc00c0 | stand-in |
| 0x2c94910 drop of the decision | 0x2cc00c0 | differs, 394 against 166 bytes; both hold two maps of 96-byte rows at +0 and +0x20 |
| 0x64f01c0 lazy static | 0x2cc00c0 | our initializer is a stand-in for 0x1568de0 |

The vtable at 0x63fe250 (size, alignment and both closure functions, 0x1568980 and 0x155fd80) and the `Location` at
0x63fe278 (std `once.rs`, 219:20) were compared with the build in an independent check and are equal, apart from
relocation fields; `verify.py` binds them by address only.

0x57faad0 (binary search), 0x51d2e70 (`BTreeMap::insert`), 0x51dcbd0 (`dying_next`) and 0x5624e00 (iterator drop)
were compared with the build during the work and are equal outside relocation fields; `verify.py` does not repeat that.

## Limits

* All type, field and function names are ours, except the names contained in the node. `#[repr(C)]` and the order of
  fields were chosen to give the observed offsets.
* Codegen-unit counts (16, and 8 for the fold) only arrange code; the fold does not match with 16.
* The binding order in `Tracker::add` is one of several that give the same bytes.
* The allocator is a shim with the call shape of jemalloc. The harness crates are never linked or run.

## Reproduce

From the repository root, rustc 1.95.0. `harness/Cargo.lock` has no registry entry. `--rebuild` makes each build twice,
each time with a new empty `CARGO_HOME`, and requires the recorded bodies.

```sh
p=research/work-items/RE-012-i3927-node-runtime-1226-peers
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 tools/run_tests.py --only tests/test_node_runtime_1226_peers_115.py
```

`offline.log` holds the output.
