# RE-012 — How does an admitted gossip listener send the EVM snapshot?

Component `node-runtime`, Linux x86-64 node #115. The reference is
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The local changes are based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses below are hexadecimal ELF VAs. Ranges exclude their end.

## Evidence

Change types: non-ui

Proof of change: The [listener snapshot trace](../RE-012-node115-gossip-snapshot/)
stopped at a continuation. The old standalone server accepted a new connection
and took prebuilt pages. [The listener](../../../src/node-runtime/src/connections.rs)
can now call [finish_gossip_snapshot](../../../src/node-runtime/src/connections/evm_kvs.rs)
with the same admitted stream and a storage callback. The [loopback tests](../../../src/node-runtime/tests/gossip_listener_replies.rs)
check both listener types, one open, cursor keys, literal frames, EOF, connection
release and subsequent traffic on the replica connection. [records.json](records.json)
contains the addresses, FDE ends and hashes, selected instructions, call bindings,
source locations, comparisons and controls. [rebuilt.hex](rebuilt.hex) holds
only compiler output, indexed by byte offsets in those records.

Test results: The [offline log](validation.txt) includes two independent
builds, five page unit tests, two new loopback tests, the other runtime tests,
selected application tests and the rerun of the earlier page admission proof.
The first runtime run hit a missing dependency artifact at the doctest step.
The rerun passed. Repository-wide tests have additional failures outside this
packet, including historical digest and clean-checkout assumptions.

Runtime logs: [validation.txt](validation.txt) includes results from the
rebuilt executables and the static comparison below. No captured executable,
external peer, key or chain was used.

## Observations

* The registered and replica paths call `2ae27c0` at `2ad29c3` and `2ace9ba`.
  After success they test the flag at +1279 traced in the snapshot packet.
  The state machine saves the stream at +28, formats the EvmState path,
  calls `2a0db40` with ECX=1 and retains a handle at +60. The saved cursor
  starts with a null pointer at +470. Each iteration copies the handle
  and the two cursor words into the task argument at +a0. The spawn
  location is `base/src/lu.rs:116:5`.
* At `2b3cd4c` the first two input words move to stack +64. The padded
  copy from +60 to +bc and two more loads from +6c and +74 put the three
  words at +c0/+c8/+d0. The 256-byte copy starts at +80. The task therefore
  has data at +40/+48/+50 and a vtable at +10. The relative entries at
  `6449650` and `6449668` lead to the producer and result reader. These
  bindings connect [the earlier admission FDE](../RE-001-node115-evm-kvs-page-admission/)
  to this listener.
* `2b2027b` selects mode 0 for a null cursor. Mode 2 consumes one row
  before the loop. End of input is allowed. A read error or length or
  byte mismatch fails the page. The overlapping immediate stores at
  `2b2031c` and `2b20329` spell `rocksdb bug`. The equal branch skips the
  row. The 32-byte stride matches two pointer/length pairs. Two carry
  selections saturate key length + 32 + value length. The large-row
  branch runs strictly above 1,000,000. A single charge above 2,000,000
  discards the prefix. A cumulative excess drops the candidate and
  returns the prefix with its old total. Iteration continues even when
  the accepted total equals the limit.
* The producer places completion state 1 at stack +150, then tag and
  four words. `2b30ad0` writes this at task +20+18. `2b15920` consumes
  the state and returns the payload from +40 through the vtable call
  at `2e4b1aa`. The join uses pending tag 46. On success (44) the caller
  gets capacity, pointer, count and charge. A nonempty page copies the
  last key at end-32 and end-24. The empty key uses pointer 1. Empty pages
  use the high-bit niche for Done. Both writes pass the stream as the
  fourth word to `2ae3cc0`, with 60.0 in the timed write state. A successful
  batch updates the saturating counters and loops at `2ae318b`. A successful
  Done exits. The write poll uses pending tag 45.
* A scan for direct E8 candidates in .text, checked against instruction
  boundaries, reaches `2701050` only from this writer, then `232baa0`
  at two sites. That wrapper calls the counter and message writer. The
  latter calls the pair writer. This establishes the selected use in the
  runtime path. Indirect or tail references and original crate ownership
  remain open.

## Implementation and comparison

The storage adapter assumes a stable inclusive scan and receives diagnostic
charges. Rust uses the existing ByteVec wire type. The standalone
[layout build](batch.rs) uses boxed slices, a two-variant enum and a
16-byte configuration prefix modeled by Option<usize>. Only the observed
field accesses and little-endian calls are established. The model uses the
project's actual EncodeError and [two checked writers](length.rs). No native
instructions are inputs to the build.

| Native FDE | Function | Raw equal | RELA bytes | Equal outside fields |
|---|---|---:|---:|---:|
| 2cd7fb0..2cd80ee | key and value writer | 294/318 | 24 | 294/294 |
| 232d8b0..232d9db | vector size | 282/299 | 20 | 279/279 |
| 2787e80..2787fce | Batch and Done | 321/334 | 16 | 318/318 |

The two reproduced length helpers at `2935e30` and `29360e0` already count
in the foundation catalogue. The three new rows cover 951 bytes. No row
is raw equal. [comparison.py](comparison.py) checks whole object identity
between builds, complete compiler FUNC sections and exact .eh_frame extents.
The only masks are four-byte RELA operands with addend -4. It checks PLT32
local symbol bindings and native E8 destinations, GOTPCREL memcpy and
overflow slots, and PC32 location records. The overflow source line
`length.rs:19:9` differs from `z_forks/bincode-fork/src/enc/write.rs:78:9`.
Each of 1,786 single-byte mutations across five functions changes either a
fixed byte or a checked displacement. All 40 changed jump-table bytes fail
the destination checks.

The allocation wrapper is 362 vs 365 bytes and the reserve helper is 127
vs 142. Both raw mismatches are retained without normalization or credit.
Storage internals, task scheduling, timeout/error conversion, diagnostics,
cleanup, panic data, unwind records, linked placement and the integrated
runtime binary remain open. No full-scope gate is requested.

## Reproduce

Run in Bash at repository root on Linux x86-64 with rustc 1.95.0, the locked
allocator dependencies cached offline, binutils, Python and Capstone.
[build.sh](build.sh) records both compiler invocations and runs the
[boundary checks](link.rs). The verifier fully disassembles each listed
FDE and exports selected ranges. The instruction addresses at the ends of
SPANS are inclusive.

```bash
p=research/work-items/RE-012-node115-gossip-evm-pages
d=work/runtime-gossip-115
bash "$p/build.sh" "$d/evm-pages-clean"
python3 -B "$p/verify.py" "$d"/evm-pages-clean/{first,second}/link.batch*.o
(cd "$p" && sha256sum -c MANIFEST.sha256)
prior=research/work-items/RE-001-node115-evm-kvs-page-admission
python3 -B "$prior/verify.py" --controls
python3 -B "$prior/relations.py"
python3 -B -m unittest discover -s tests -p test_node115_evm_kvs_page_admission.py -v
export CARGO_TARGET_DIR="$PWD/$d/target" CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
```

Next question: which receive limits, checkpoint decisions and commit order
apply to a page sent on the same connection?
