# RE-011 #3918 | EvmState MessagePack readers 0x1a1d3e0, 0x4aeb2f0, 0x3197450

Component evm, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static work only. No gate change.

## Observations

| Range (end exclusive) | Bytes | `HyperEvm` reader and its calls | `evm_db` missing-field helper |
|---|---:|---|---|
| 0x1a1d3e0..0x1a1e8a9 | 5,321 | 0x18d0d90: 0x18d0ff1, 0x18d1542 | 0x269a140, one caller |
| 0x4aeb2f0..0x4aec7b9 | 5,321 | 0x4bf7ee0: 0x4bf8141, 0x4bf8692 | 0x4e342b0, one caller |
| 0x3197450..0x3198989 | 5,433 | 0x33b8530: 0x33b878d, 0x33b8f69 | 0x3f0f2e0, one caller |

* Each extent is one FDE. The reader accepts a map or a sequence with `evm_db` and `block_hashes`.
* The missing `block_hashes` error is built in place. The missing `evm_db` error is built by a separate 104-byte
  function that also has a success path. At 0x269a140 it lies directly behind the JSON reader of `EvmDb` (0x2699f40).
* The error call for a missing `block_hashes` has its own landing pad, a lone `jmp` (0x1a1e81a, 0x4aec72a, 0x31988bf)
  into the common one. The common pad drops only `block_hashes`.

## Reconstruction

`db.rs` replaces the `EvmDb` stand-in of the RE-011-alt-evm-decoders harness, as prepared by
RE-011-evm-hyper-drop-3030f20. Two properties of `EvmDb` close the gap that earlier attempts left open:

1. `EvmDb::deserialize` reads the marker with `?` and then converts it. With `#[serde(from)]`, `Result::map` or a
   `match`, the function is small enough for the MIR inliner, and the reader comes out 38 bytes longer.
2. `EvmDb` has drop glue. The empty `Drop` is optimised away, but while `evm_db` is alive the missing `block_hashes`
   error needs its own cleanup block. Without it each reader is one `jmp` short (5,316 against 5,321 bytes). The
   `nodrop` build keeps that as a negative control.

Inference: the node's `EvmDb` is a handle whose drop glue is empty after optimisation. What it holds is not shown here.
The type and variant names come from the target's strings, the field names from its key comparisons.

The two 5,321-byte readers come from the default build. The 5,433-byte reader is the same source with
`-import-instr-limit=70`: fewer functions are imported before inlining, so a second cleanup of the `block_hashes` slot
after a successful read survives. ThinLTO's default limit is 100 and drops by a factor of 0.7 for each further import
hop, so 70 is the budget of a reader that was itself imported once. The node has this reader three times, in
different parts of `.text`. That it was imported once there is an inference; the option only selects the variant.
All tested limits from 58 to 74 give this body. The limits 82, 90 and 100 give the shorter one.

## Comparison

| Reader | Build | Raw equal | Fields | Equal outside fields |
|---|---|---:|---:|---:|
| 0x1a1d3e0 | plain | 5,007 | 82 | 4,993 of 4,993 |
| 0x4aeb2f0 | plain | 5,008 | 82 | 4,993 of 4,993 |
| 0x3197450 | near | 5,103 | 84 | 5,097 of 5,097 |

`census.py` checks the calls from `HyperEvm`, decodes every relocation at its instruction, requires one target per
symbol, recomputes all 486 jump-table labels per reader, compares strings, slices, vtable shape and panic locations, and
compares the CFI program and the exception table (`census.json`, `unwind`). `bodies.bin` holds the unchanged object text;
the two 5,321-byte windows share one body.

Rejected: truncation, a flipped opcode, a shifted start, every single omitted mask, the source without `Drop`, and a
field renamed to `block_hashez`.

## Limits

* 18 distinct direct callees per reader. 14 of them, including the `evm_db` helper, agree outside their own relocations in
  the same build. The others differ, mostly in how much drop glue is inlined; `census.json` lists sizes and residuals. No credit is
  taken for any callee here; all are registered elsewhere or left alone.
* Relocated bytes stay masked. Allocator, panic and formatter targets are identified by symbol and address, not rebuilt.

## Reproduce

```sh
p=research/work-items/RE-011-evm-state-rmp-3197450
for n in a b; do
    bash "$p/build.sh" "work/state-$n"
    python3 -B "$p/census.py" "work/state-$n" > "work/state-$n.log"
    cmp "$p/offline.log" "work/state-$n.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

rustc 1.95.0 (59807616e, LLVM 22.1.2), locked crates offline, Python 3.12, Capstone 5, pyelftools. Only the two Rust tests
in `checks.rs` execute: both key orders, ignored keys, sequences, missing, duplicate and truncated input. `--write`
on `census.py` made the stored files; `register.py` adds the windows.
