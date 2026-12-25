# RE-011 #3918 | HyperEvm and EvmState JSON readers 0x1e95b10, 0x4044ce0, 0x1f8aeb0, 0x40ea0d0

Component evm, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static work only. No gate change.

## Observations

| Range (end exclusive) | Bytes | Reader | Calls to `EvmState` / `EvmBlock` / `BuildBlockContext` readers |
|---|---:|---|---|
| 0x1e95b10..0x1e99421 | 14,609 | `HyperEvm`, first copy | 0x1f8aeb0 x2, 0x22eb590 x2, 0x1ee3ee0 x4 |
| 0x1f8aeb0..0x1f8bb97 | 3,303 | `EvmState`, first copy | |
| 0x4044ce0..0x4048593 | 14,515 | `HyperEvm`, second copy | 0x40ea0d0 x2, 0x4212d60 x2, 0x40c7460 x4 |
| 0x40ea0d0..0x40ead8e | 3,262 | `EvmState`, second copy | |

* Each extent is one FDE and decodes completely (2,714, 673, 2,666 and 716 instructions).
* Both `HyperEvm` readers take the two context defaults through the GOT slots 0x64e2988 (0x434b9a0) and 0x64e2990
  (0x434b950), and drop a `BuildBlockContext` at 14 places (0x1db12d0, 0x3f3e240).
* Fields and their order are those of the MessagePack readers (RE-011-evm-hyper-rmp-33b8530): 15 fields, of which `state2`,
  `latest_block2` and `is_initialized` have no default.

## Reconstruction

The source is the RE-011-node115-evm-json-readers harness with the changes in `build.sh`:

1. serde_json 1.0.152, `EvmDb` with drop glue and a two-step reader (`db.rs` of RE-011-evm-state-rmp-3197450), context
   defaults without inlining attributes, and the clock behind a crate boundary, all as in the MessagePack packets.
2. The first copy keeps wire transactions in `EvmBlock`. The second holds converted transactions (`BlockBody` of
   RE-011-evm-hyper-drop-3030f20). This is the same split as in the MessagePack readers.
3. The `io::Error` drop stays out of line. The first copy uses `retain.rs` of RE-011-evm-block-json-22eb590, the second
   two uncalled users of that drop (`keep.rs`).
4. ThinLTO's import budget is 70 instead of 100 (`-import-instr-limit=70`).

Points 3 and 4 are build devices we chose. They stand for other users of the same drop and for one more import hop (LLVM
multiplies its limit of 100 by 0.7 per hop). They are not claims about the node's source or crate split.

## Comparison

| Reader | Build | Raw equal | Fields | Equal outside fields |
|---|---|---:|---:|---:|
| 0x1e95b10 | first | 13,563 | 277 | 13,501 of 13,501 |
| 0x1f8aeb0 | first | 3,036 | 71 | 3,019 of 3,019 |
| 0x4044ce0 | second | 13,449 | 280 | 13,395 of 13,395 |
| 0x40ea0d0 | second | 2,954 | 80 | 2,942 of 2,942 |

`census.py` decodes every relocation at its instruction, requires one target per symbol, checks the call counts above,
recomputes the 16 jump-table labels of each `HyperEvm` reader, compares strings, slices, vtable shape and panic locations by
content (an operand inside a merged fixed-size entry is compared as the whole entry), and compares the CFI program and the
exception table. `bodies.bin` is unchanged object text.

Rejected (`offline.log`): truncation, a flipped opcode, a shifted start, every single omitted mask, the default import budget
(14,755, 14,539 and 3,040 bytes), the other copy's build, the second build without `keep_drop` (14,341 and 3,184 bytes), and
`mrb` renamed to `mrc`, which only the string comparison sees.

## Limits

* `offline.log` names the direct callees whose bodies differ in the same build. Among them are the `BuildBlockContext` reader
  (4,388 against 4,773 bytes, 4,453 against 4,886), the second `EvmBlock` reader (1,032 against 1,020) and readers of other
  collections. Some are matched in other packets with other builds. No credit is taken for any callee.
* The block and transaction conversions are stand-ins, as in the source harness. They are only called here.
* The clock is bound by symbol name through an `extern "Rust"` declaration in the temporary probe. It relies on the same
  compiler, target and Chrono build on both sides and says nothing about the node's crate graph.

## Reproduce

```sh
p=research/work-items/RE-011-evm-hyper-json-1e95b10
for n in a b; do
    bash "$p/build.sh" "work/json-$n"
    python3 -B "$p/census.py" "work/json-$n" > "work/json-$n.txt"
    cmp "$p/offline.log" "work/json-$n.txt"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

rustc 1.95.0 (59807616e, LLVM 22.1.2), locked crates offline, Python 3.12, Capstone 5, pyelftools, GNU nm. Only the two Rust
tests in `checks.rs` execute: every key order, defaults, an unknown key, missing and duplicate required fields and wrong
input kinds. `--write` on `census.py` made the stored files; `register.py` adds the windows.
