# RE-002 · Tokio signal driver and std I/O error dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All nine FDEs between 0x5ce6df0 and 0x5ce75b0 match. The
[complete text interval](linked-text.bin) consists of 1,172 newly
linked body bytes, 739 bytes in five previously exact FDEs and 73
bytes of linker padding. SHA-256 is
`587f028bda664db3a3bcd2f3597b8a0e61cf7f5eca30449fe616a4fd5d9c43a0`.

| Start | Body | Bytes | Registry |
| --- | --- | ---: | --- |
| 0x5ce6df0 | std::io::Error::kind | 192 | New |
| 0x5ce6f80 | Tokio I/O driver drop glue | 42 | New |
| 0x5ce71f0 | signal::Driver::new | 388 | Upgrade |
| 0x5ce7380 | signal::Driver::process | 550 | Upgrade |

[The verifier](rebuild.py) reuses the locked
[Tokio runtime](../RE-002-node115-tokio-runtime-link/README.md)
and [timer](../RE-002-node115-tokio-timer-link/README.md) source
builds. It uses the runtime's RawVec functions and the timer build
with eight Tokio codegen units for the remaining methods. All FDEs
are checked using source section sizes, alignment and actual
unwind extents. The [report](linked-comparison.json) records every
ordinary field, all 45 individual destination shifts in the four
new matches and 15 more for existing bodies. Rust keeps its MIT or
Apache-2.0 terms and Tokio its [MIT license](../RE-002-node115-tokio-runtime-link/TOKIO-LICENSE).

* The switch for std::io::Error::kind has 126 PC32 fields targeting
  the same section. Of the four-byte-aligned placements in the local
  Tokio literal range, only 0x94d074 reproduces the complete
  [504-byte table](jump-table.bin). Every entry is independently
  shifted and rejected. Neither table nor instruction operands are
  copied from the target. The table receives no additional FDE credit.
* The earlier 112-byte static group binds signal::GLOBALS. The
  self-pipe message is a complete 16-byte constant. The original
  addends distinguish the signal registry fields. The timer build
  has a different GLOBALS symbol hash, so the verifier also compares
  the two initializers before assigning the same placement.
* Two parking_lot RwLock helpers immediately precede lock_bucket_checked.
  The consecutive FDEs, RELATIVE relocations and source order fix
  the GOT slots. Of GOT-addressed FDEs within 1,550 bytes of the
  source size, these also have the highest counts of relocation-free
  ten-byte fragments sampled at stride 11. Scores are 166 vs 7 and
  51 vs 16. Interchanging the slots fails. The two helpers differ
  in size from the inputs and remain open. These placements, the
  original Cargo graph and concrete types of shared templates remain
  inferences. The reported body comparisons are unmasked.

## Offline replay

Use Rust 1.95.0, the locked runtime cache, GNU as, rust-lld and Python
with pyelftools 0.33. The [offline log](offline.log) preserves both
replays using the earlier probe objects. Neither executable was run.

```sh
p=research/work-items/RE-002-node115-tokio-signal-link
base=research/work-items/RE-002-node115-tokio-runtime-link
timer=research/work-items/RE-002-node115-tokio-timer-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
bash "$base/compile.sh"
bash "$timer/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
