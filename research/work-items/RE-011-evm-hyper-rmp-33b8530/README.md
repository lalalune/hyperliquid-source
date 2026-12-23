# RE-011 #3918 | HyperEvm MessagePack readers 0x18d0d90, 0x4bf7ee0, 0x33b8530

Component evm, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static work only. No gate change.

## Observations

| Range (end exclusive) | Bytes | `EvmState` reader | `HyperEvm` drop | `BuildBlockContext` drop |
|---|---:|---|---:|---:|
| 0x18d0d90..0x18d4f3b | 16,811 | 0x1a1d3e0 (5,321) | 0x18a8830 (995) | 0x18a3200 (216) |
| 0x4bf7ee0..0x4bfc08b | 16,811 | 0x4aeb2f0 (5,321) | | |
| 0x33b8530..0x33bc7a7 | 17,015 | 0x3197450 (5,433) | 0x3030f20 (859) | 0x302b550 (316) |

* Each extent is one FDE and decodes completely. Fields and their order are those of RE-011-alt-evm-decoders: 15
  fields, of which `state2`, `latest_block2` and `is_initialized` have no default.
* All three call the two context defaults through the GOT slots 0x64e2988 (0x434b9a0) and 0x64e2990 (0x434b950).
* All three call an out-of-line `EvmBlock` reader (0x22eb9a0, 0x4212c50 and a third copy) from both input forms.
* The sequence form of a byte buffer is a separate function (0x183b090, 0x2fc0e20).

## Reconstruction

The source is the RE-011-alt-evm-decoders harness with four changes, all in `build.sh`:

1. `EvmDb` with drop glue and a two-step reader, `db.rs` of RE-011-evm-state-rmp-3197450.
2. `BuildBlockContext::small` and `::big` have no inlining attribute. The compiler keeps them as calls here.
3. The first bucket comes from `node115_base::time::unix_millis` of 1971-01-01 behind a crate boundary, as in
   RE-011-evm-hyper-seq-2fc0e20, instead of a constant.
4. ThinLTO's import budget is 70 instead of 100 (`-import-instr-limit=70`).

Two layouts of `EvmBlock` occur. In the first two copies its transactions drop as wire records (`wire` build, conversion
derived with `serde(try_from)`). In the third they are converted transactions (`lifted` build, `BlockBody` of
RE-011-evm-hyper-drop-3030f20, `block.rs`). Each build matches its own copies and is refused for the other.

Change 4 is a compiler setting we chose, not one we found in the target. 100 is LLVM's default and each further import
hop multiplies it by 0.7, so 70 fits a reader that was itself imported once. The limits 58, 66 and 74 give the same
17,015 bytes; 82, 90 and 100 give 16,968 bytes in both layouts, because the slot of
`disabled_core_writer_actions` is then kept in registers. How the node's crates were split is not recovered.

## Comparison

| Reader | Build | Raw equal | Fields | Equal outside fields |
|---|---|---:|---:|---:|
| 0x18d0d90 | wire | 15,828 | 260 | 15,771 of 15,771 |
| 0x4bf7ee0 | wire | 15,821 | 260 | 15,771 of 15,771 |
| 0x33b8530 | lifted | 15,993 | 263 | 15,963 of 15,963 |

`census.py` decodes every relocation at its instruction, requires one target per symbol, checks the number of calls to the
functions named above, recomputes the 484 jump-table labels of each reader, compares strings, slices, vtable shape and
panic locations by content, and compares the CFI program and the exception table. `bodies.bin` is unchanged object text;
the first two windows share one body.

Rejected (`offline.log`): truncation, a flipped opcode, a shifted start, every single omitted mask, the default import budget,
the other `EvmBlock` layout, the source without `EvmDb`'s drop glue (its `EvmState` reader has another size), and `mrb`
renamed to `mrc`, which only the string comparison sees.

## Limits

* 43 distinct direct callees per reader. `offline.log` names those that differ in the same build. The nested
  `BuildBlockContext` reader (0x1b045f0, 0x315de10; 7,394 against 7,851 bytes) and the
  `BTreeSet<(u8, usize)>` reader differ in the first and third copy; they are matched in other packets with other builds. No credit is
  taken for any callee.
* The block and transaction conversions are stand-ins, as in RE-011-alt-evm-decoders. They are only called here.
* The clock is bound by symbol name through an `extern "Rust"` declaration in the temporary probe. It relies on the same
  compiler, target and Chrono build on both sides and says nothing about the node's crate graph.

## Reproduce

```sh
p=research/work-items/RE-011-evm-hyper-rmp-33b8530
for n in a b; do
    bash "$p/build.sh" "work/hyper-$n"
    python3 -B "$p/census.py" "work/hyper-$n" > "work/hyper-$n.log"
    cmp "$p/offline.log" "work/hyper-$n.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

rustc 1.95.0 (59807616e, LLVM 22.1.2), locked crates offline, Python 3.12, Capstone 5, pyelftools, GNU nm. Only the two Rust
tests in `checks.rs` execute: every key order, defaults, an unknown key, missing and duplicate required fields, and a
failing block conversion. `--write` on `census.py` made the stored files; `register.py` adds the windows.
