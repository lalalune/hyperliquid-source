# RE-005 #3907: the eight drop functions that the #115 codecs call only while unwinding

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `b2feeec38f`.
- Claim status: the rows are observations, produced by interpreting target instructions with `tools/x86_115.py`.
- Scope: the eight functions with the role "drop glue" in the closed inventory that had never run.

| Function | Drops | Called from |
| --- | --- | --- |
| `0x22faa70`, `0x2a95010`, `0x57d7100` | key-value row: two boxed slices | `0x232c391`, `0x2b20f96`, `0x58258bf` |
| `0x57e1ab0` | page: optional vector of such rows | `0x5821a89` |
| `0x2aa0ec0`, `0x4f2f630` | content of a shared attachment list, 40-byte rows | `0x270761f`; `0x4fadc77`, `0x4fb039f` |
| `0x2ac2f30`, `0x4f353a0` | content of a shared block | `0x270764b`; `0x4fb0374` |

A scan of the text section finds these direct calls and no pointer to any of the eight in relocated data. The values are
built by the target's own decoders (`0x5821940`, `0x4eff5f0`) and then dropped by a direct call. That a decoder really
unwinds into them is not run here.

## Rows and findings

`vectors.tsv` has 113 rows. Each fixes the frees in order. The verifier checks that every buffer below the value is freed
once with its size and that nothing else is.

- A row frees the key, then the value. Empty slices own nothing.
- An attachment is freed only when its count reaches zero. An attachment held elsewhere loses one count.
- The shared allocation around a block or a list stays. The functions drop its content only.
- Blocks cover both parents, the optional commit proof, and vote maps in ring and in tree form.

## Rust comparison

`src/bincode-fork/tests/drop_glue_115.rs` builds the same rows, pages and lists from std types of the target's size and
compares the order and size of all frees on 55 rows. All agree. The 58 block rows are not compared, because `BlockWire`
keeps votes in vectors.

## Controls

- Each of the 22 conditional branches that ran in the eight functions was inverted. All change a row.
- `rust_mutants.py`: 4 wrong ownership models fail the test.

## Reproduce

```sh
P=research/work-items/RE-005-i3907-drop-glue-emulation
python3 -B $P/verify.py
python3 -B $P/rust_mutants.py
(cd src/bincode-fork && cargo test --offline --locked --test drop_glue_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- 243 of the 316 instructions ran. The other 73 are no-ops and the cleanup when a destructor unwinds.
- The allocator is a model. The reference counts are changed by one thread only.
