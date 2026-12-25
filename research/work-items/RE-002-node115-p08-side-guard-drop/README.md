# RE-002 #11390 · Unwind guard drop of the cloned order-book sides (0x5b0e1b0, 0x5b115c0)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Rust-core part list p08. Nothing is executed: the probe is only compiled.

## Observations (binary)

- 0x5b0e1b0..0x5b0e27f and 0x5b115c0..0x5b1168f (207 B each, complete .eh_frame FDEs) are equal apart from branch
  and rip-relative displacements and call the same targets: VecDeque Drop 0x5859230, the level BTreeMap IntoIter
  drop 0x5252e30 (registered by RE-006-level-iter-5252e30), jemalloc sdallocx through GOT 0x64df4a0, _Unwind_Resume.
- Each has one caller, a landing pad in 0x5b41380 (+0x1b2d) and 0x5b44140 (+0xe8a). The caller clones two adjacent
  32-byte L1Map-shaped maps at +0xa8 and +0xc8 (136-byte entries) one after another, with r12 = 0 while the first
  is cloned and 1 for the second, and later clones IndexMapCore<Oid, BookOrderKey> (0x4ed09d0). On unwind it passes
  (array pointer, r12) to the targets.
- The target tests the count once and drops one element: no loop.

## Inference

The targets are `core::ptr::drop_in_place::<core::array::Guard<Side>>` of the `[Side; 2]` clone inside the order-book
Book clone; LLVM narrowed the initialised count to 0..=1, so the slice loop became one test. Ownership (orderbook,
dependency rust-core) follows from the callers; original type names are not known.

## Result

[src/bin/side_guard_drop.rs](src/bin/side_guard_drop.rs) clones a `([Side; 2], u64)` with the stand-in level types of
[RE-006-level-iter-5252e30/probe.rs](../RE-006-level-iter-5252e30/probe.rs). Built with Rust 1.95.0, ThinLTO, 16 codegen
units, overflow checks, jemalloc 0.6.0 and `-Cllvm-args=-inline-threshold=300`, the Guard drop equals both targets
outside its 5 relocation fields, and every operand resolves to the addresses above ([records.json](records.json),
[offline.log](offline.log)). `rebuild.py --discover` over all unregistered FDEs found exactly these two windows (414 B).

Controls ([controls.py](controls.py), output in offline.log): the default threshold and threshold 225 give a 128-byte
body that tail-calls BTreeMap Drop::drop; so does threshold 300 when the IntoIter has no other users
(`--cfg single_user`), because the IntoIter drop is then inlined into BTreeMap::drop. Node #115 behaves like a build
where the IntoIter drop has several users (RE-006 lists level removals and array drops as its callers).

Limitations: Row and Map are layout stand-ins (field types inferred from destruction only); the other probe
functions are not compared. Relocation fields are checked by operand resolution against #115, not by linking.

## Reproduce

```sh
p=research/work-items/RE-002-node115-p08-side-guard-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B $p/rebuild.py
python3 -B $p/rebuild.py --build "$TMPDIR/sg"
python3 -B $p/register.py
python3 -B $p/controls.py "$TMPDIR/sg-ctl"
```

The first command compares the stored bodies with the node, the second compiles afresh (cached crates, offline),
the third checks the shard and digests, the fourth runs the controls.
