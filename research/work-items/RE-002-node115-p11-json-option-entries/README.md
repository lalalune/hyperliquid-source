RE-002 · serde_json pretty map entry for an optional B-tree set written through an out-of-line `collect_seq`
============================================================================================================

- Component: dependency `vendored-crates` (serde 1.0.229, serde_json 1.0.154), registered under `foundation`; no first-party credit. owners.tsv.gz names all three extents `crate:serde_json` (rule library-location).
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #11389. Shape `7b187f88d9` (3 FDEs of 232 bytes: 0x25a6bd0, 0x464c810, 0x50703e0).
- Claim: the 3 complete `.text` FDEs equal one compiled body outside relocation fields (observation, `offline.log`). Registry: 3 new windows, 696 bytes, 618 raw-equal, shard `research/byte-windows/dep-vendored-crates-p11.json`. None was registered before.

Question
--------

The three FDEs call the registered key writer (0x26077c0 / 0x4713ba0 / 0x510d230), write `: `, test a byte tag at offset 0 of the value, write `null` when it is zero, and otherwise call one registered 1,085-byte function (0x254fa00 / 0x4614d00 / 0x5062510) with `(serializer, value + 8)`. That callee writes `[`, walks a B-tree with `btree::map::Iter::next` (0x2387b20) and writes each element through the 20-byte hex writer 0x2630fd0. Which source and build produce the 232-byte entry?

Answer
------

`<Compound<&mut Vec<u8>, PrettyFormatter> as SerializeMap>::serialize_entry::<str, Option<BTreeSet<T>>>`. `Option<BTreeSet<_>>` has no niche, so the tag is a separate byte at offset 0 and the set starts at offset 8. `BTreeSet::serialize` is inlined, and the call is the out-of-line `Serializer::collect_seq::<&BTreeSet<T>>`, whose first argument is the serializer. The harness element type is `Hx`, a 20-byte value written with `collect_str`; it stands in for the real 20-byte element (not identified here). The entry body does not depend on the element type, but the compiled `collect_seq` does, so the value callees extent differs from the targets (`callee_extent_differs` = 3; the value callees are not claimed).

Build condition, found by compiling both ways:

- With a single user of `collect_seq::<&BTreeSet<T>>`, it is inlined into `BTreeSet::serialize`, which then stays out of line and is called as `serialize(&set, serializer)` (argument registers swapped; 232 bytes, but different bytes). A second user, a `#[serde(serialize_with = "cs")]` field that calls `s.collect_seq(x)` on a plain `BTreeSet<Hx>` (harness `opt2::O1`), keeps `collect_seq` out of line, and the entry then matches all three target copies.
- The rest of the harness (the `Hx` `collect_str` user and the `Vec` growth users) is copied unchanged from [RE-002-node115-p11-json-vec-strides](../RE-002-node115-p11-json-vec-strides/) so that the key writer stays out of line as in #115.

`rebuild.py` builds through `/tmp/node115-p11-json-option-entries` (Cargo hashes the absolute path into crate names, as in RE-010).

Method
------

As in RE-002-node115-p11-json-vec-strides. `rebuild.py --build DIR` compiles `harness/` with rustc 1.95.0 (offline, locked, release, `lto = "thin"`, overflow checks, `-C save-temps -C symbol-mangling-version=v0`), keeps the pretty `serialize_entry::<str, Option<BTreeSet<Hx>>>` function and compares it with every complete #115 FDE of the same length that no other packet registers. A window is accepted when every byte outside the relocation fields is equal, the literal operand (`internal error: entered unreachable code`) reads the same bytes and every direct call to a function of the same build lands on a complete FDE start. `PROBE_ALL=1` prints every match of every compiled function instead (used only while probing).

Results
-------

| Window | Key writer | Value callee (registered) |
| --- | --- | --- |
| 0x25a6bd0 | 0x26077c0 | 0x254fa00 `collect_seq`, 1,085 B |
| 0x464c810 | 0x4713ba0 | 0x4614d00 `collect_seq`, 1,085 B |
| 0x50703e0 | 0x510d230 | 0x5062510 `collect_seq`, 1,085 B |

3 functions, 696 bytes, 618 raw-equal, 3 literal operands checked, 6 negative controls failed as expected, 1 distinct body (`offline.log`). Two clean builds produce the same result.

Unknowns
--------

- The real element type of the set and the struct that owns the field. The field name is known: the wrappers 0x293b130, 0x3d2b240 and 0x5aad100 load the 12-byte key `frozen_users` and tail-jump to 0x25a6bd0, 0x464c810 and 0x50703e0 (from PR 16338, rechecked by disassembly). 0x254fa00 is reached from the exchange field writer table in RE-010-i3919-exchange-serialize-field-pretty (field `qus`), but that is not proved for these three entries.

Replay
------

`python3 research/work-items/RE-002-node115-p11-json-option-entries/rebuild.py` replays `bodies.bin` and `comparison.json` against the target (no build); `tests/test_p11_json_option_entries_115.py` runs it.
