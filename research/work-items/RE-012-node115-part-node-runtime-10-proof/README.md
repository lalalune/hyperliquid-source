# RE-012 #3927 | Restart timer deadline on Linux x86-64 node #115

The deadline tests use the restart crates at 2fa41af074379a164f76d22bfc6079c9053df532 with the additions in this change.
Input artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF image VAs. No native node execution.

## Evidence

Change types: non-ui

Proof of change: The restart delay crate already constructs a wait plan and drives the receive and timer futures. The new
WaitPlan::deadline consumes supplied successful clock samples and returns
the selected deadline or a distinct error. tests/deadline.rs joins it to
first_wait. A zero rounded from a positive input still samples the clock.
A conversion error and an immediate wait take no samples.

### Observations

The [earlier conversion](../RE-015-node115-restart-delay-timer/README.md)
provides the path inside the poll. disassembly.log checks four actual
.eh_frame records using their PC-relative start and range, and selected
blocks within them. The restart call at 2af017d passes F+150 after clearing
F+1e0. The poll calls through 64e13a0 at 2a90c51 with output at rsp+20.
The relative relocation resolves to 5cf2150. Both 5cf216f and 5cf21b6
pass 1 to 5c842e0, which calls clock_gettime through 64e1248 and checks
the returned nanoseconds below one billion on success.

5cf2177 adds duration seconds to the signed seconds sample. SETO XOR
the duration sign bit branches to 5cf21b1. For unsigned durations with
bit 63 set, a signed negative addition must underflow for the corresponding
unsigned addition to fit. Otherwise signed overflow means retry.
Nanoseconds carry at one billion. INC overflow also retries. The extra
equality test at 5cf21a4 cannot fire for normalized operands whose sum
is at most 1,999,999,998. Retry adds 0x38640900 seconds to the second
sample, retaining its nanoseconds. JO targets 5cf22a0 with the overflow
message recorded in the log. Successful driver paths converge at
5cf2261 and write seconds and nanoseconds at output +60 and +68 (hex).

### Interpretation and limits

The two calls represent independent monotonic samples. The Rust API
reports the panic edge as InstantOverflow. The comparison uses a Python
flag model derived from those branches and an optimized Rust probe.
Synthetic extremes exercise the arithmetic contract, including signed
times and durations beyond the normal cap-30 path. They establish no
production reachability. Clock failures, driver availability, scheduling,
wakeups and unwinding remain outside this slice. Next check driver lookup
failure before publication. No masks or new byte candidates. The existing
listen-bind-delay and tokio-semaphore-link packets already cover the poll
and sleep bodies. No gate change.

Test results: Rust 1.95.0 (59807616e), Capstone 5.0.7, pyelftools 0.32.
The initial seven tests passed. The flag model agrees on 972 inputs including 150
replacement overflows. Flipping the low immediate bit in a copy of the
decoded ADD gives 300 disagreements. Initial test compilation found a
moved plan, then a missing dereference during the switch to borrowing.
Both were corrected. Boat's upstream refresh encountered missing LFS
object 20c23ae5 in the unrelated owners packet. Only the assigned paths
were staged. The exact submitted commit is supplied with the review.

Runtime logs: tests.log contains Cargo stdout and disassembly.log contains
the static trace and comparison. Replay from repository root with

```sh
p=research/work-items/RE-012-node115-part-node-runtime-10-proof
s=src/node115-restart-delay
make doctor
make verify
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml --check
cargo +1.95.0 test -j2 --offline --locked --manifest-path $s/Cargo.toml --target-dir work/r10target
python3 $p/verify.py >work/r10check
cmp work/r10check $p/disassembly.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The original tests.log records the initial isolated crate. The integrated verifier builds the delay library with its locked restart-threshold dependency. It compares the same 972 inputs and corrupts the replacement delay immediate in memory. The original disassembly.log is unchanged.

The integrated check against 2fa41af074379a164f76d22bfc6079c9053df532 ran on macOS arm64 with Rust 1.95.0, Capstone 5.0.7 and pyelftools 0.33. The target remained the pinned Linux x86-64 ELF. The check runs only local Rust and static inspection. The retained Linux comparison logs use pyelftools 0.32. The pyelftools version line is the only output difference.
