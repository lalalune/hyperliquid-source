# RE-002 · Tokio worker creation, task cleanup and wakeups

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked bodies](linked-code.bin) cover 25 complete FDEs and 11,156
bytes. The [report](linked-comparison.json) records 17 existing IDs with
the same input section hashes and 8 new Rust core drop methods. The
[three separately checked intervals](linked-text.bin) include 172
additional bytes of alignment. The file concatenates them in address order.

| First | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5ce9aa0 | 0x5cea7c0 | 19 | 3,360 | 109 |
| 0x5ceb1b0 | 0x5cecc60 | 5 | 6,832 | 48 |
| 0x5cedd20 | 0x5cee190 | 1 | 1,136 | 15 |

The second interval includes worker::create at 0x5ceb6d0, 4,570 bytes
with 94 fields. The [verifier](rebuild.py) links the original object
sections from the [Tokio runtime probe](../RE-002-node115-tokio-runtime-link/README.md).
It applies PC32, PLT32 and GOTPCREL, lets rust-lld relax two GOTTPOFF
loads and compares raw bytes, with no masks in any final comparison.
It rejects each shifted destination independently. No target instruction
operand supplies a relocation value. Tokio 1.53.1 retains its
[MIT license](../RE-002-node115-tokio-runtime-link/TOKIO-LICENSE).
The Rust libraries retain their MIT or Apache-2.0 terms.

## Independent placement and limits

* Source order, 16-byte section alignment, FDE extents and a RELATIVE
  table of four waker functions fix the worker positions. The Location
  group from worker.rs and its inlined helpers fixes the repeated
  sharded_list.rs and batch.rs records. The adjoining source strings
  "park missing" and "core missing" disambiguate the latter. Each of
  the two eight-byte floating constants occurs once. The earlier
  jemalloc and tracing proofs supply additional GOT anchors.
* The [context proof](../RE-002-node115-tokio-context-link/README.md)
  places the parker at offset 3,432 of the 4,480-byte TLS segment.
  The last two std .tbss inputs, CURRENT and ID, are each eight bytes.
  Their inferred positions immediately before the parker are 3,416
  and 3,424. A separate std::thread::current::init_current prefix
  validates both. Only this pair of 203 adjacent aligned placements
  reproduces the complete first 53 bytes at 0x5c9d1f0. That prefix
  and the helper itself receive no credit. The worker run then matches
  with displacement −1,064. The earlier CONTEXT at −4,400 resolves run_task.
* Several symbols share helper sections and have distinct GOT slots.
  The verifier preserves each source symbol identity. In separate
  FDEs it evaluates every combination of locally placed helper slots
  or duplicate body addresses. Each witness admits exactly one complete
  raw match. Builder drop fixes the three Arc aliases. Separate
  shutdown_core, RegistrationSet, VecDeque, Context::run and Defer
  witnesses fix four of five symbols for one grow_one helper and two
  of three for another. This leaves a single unused slot for each
  remaining source symbol. The equal inventories and one-to-one alias
  assumption are explicit checks. Context::run also fixes the std
  assert_failed slot. No worker::create operand participates in this
  selection. Assuming GOT slots follow consecutive grow_one calls
  incorrectly puts 0x64ecc20 at +1250. The report retains the rejection
  and the successful 0x64ecc40 destination.
* In total the eight finite witnesses cover 7,231 bytes, 114 trials and
  152 individual negative controls. The report keeps them outside
  `records`. They add zero registered bytes. Readiness::poll has only
  a finite match and supplies no binding. The three Wave 20 drop IDs
  ending in 5cea430, 5cea520 and 5cea5d0 keep their prior identifiers.
  The separate worker placement supports a byte match, leaving specific
  source types open where templates coincide.
* Helper attribution remains conditional. OwnedTasks::new at 0x5cdea10
  and Driver::park at 0x5ce0850 differ in length from their inputs.
  Each abuts its unique source neighbor and has the highest count of
  relocation-free 10-byte source fragments among nearby FDEs of comparable
  size. Scores are 39 vs 5 and 43 vs 5, respectively. The queue placement
  assumes push_overflow at 0x5ce3670 immediately precedes the earlier
  push_back census row at 0x5ce3920, followed by the independently
  matched steal_into. The differing helper bodies receive no credit.
  Source templates omit only listed relocation spans for helper discovery.
  Worker and timer gaps, the historical Cargo graph, runtime behavior
  and whole-library equivalence remain open.

## Offline checks

From the repository root use Rust 1.95.0, the locked Cargo cache,
GNU as, rust-lld and Python with pyelftools 0.33. This reuses the
two earlier locked source builds. Neither executable was run.
See the [offline log](offline.log) for the repeated comparison,
control counts and rejected alternatives.

```sh
p=research/work-items/RE-002-node115-tokio-worker-link
base=research/work-items/RE-002-node115-tokio-runtime-link
context=research/work-items/RE-002-node115-tokio-context-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
bash "$base/compile.sh"
bash "$context/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
