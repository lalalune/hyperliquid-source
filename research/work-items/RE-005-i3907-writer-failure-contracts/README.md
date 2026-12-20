# RE-005 · Writer failure boundaries in the optimized codec

[Serialization #3907](https://github.com/lalalune/hyperliquid-source/issues/3907)
requires exact output and state on encoder failure. On
`3c34c39daeaed4bb4b9d945d476ef89338ac14d0` the opt-in counter can wrap in release
mode. The default API already reports its own recoverable errors. The
production change is confined to one addition in the opt-in
[SizeWriter](../../../src/bincode-fork/src/enc.rs).

The reference is Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target addresses below are linked virtual addresses. Static
interpretation only. The only running encoders are reconstructed Rust.

## Counterexample

Encode unsigned 251 using the standard configuration. At `0x5822850`
the marker consumes one byte, then the payload consumes two. With
three bytes left the counter reaches `u64::MAX`. With two bytes left
the marker commits and the payload addition carries. The counter
remains at `u64::MAX - 1`. The overflow path calls `0x1681da0` via
`0x64df520` with the `enc/write.rs:78:9` location at `0x64b0ef0`.
The [scalar interpretation](../RE-005-i3907-scalar-encoder-emulation/README.md)
checks that binding and both counters.

The marker store at `0x582288c` is `48 89 0e`. Then `48 83 f8 fd 73 62`
compares the original count with `u64::MAX - 2` and branches when it
is at least that large. The later `48 83 c0 03 48 89 06` commits the
full width only on success. On the growth path the failure branch
`74 14` at `0x5963a78` skips the capacity update and leads to
`ff 15 fa b9 b7 00` at `0x5963a98`, through the `0x64df498` slot.
These byte sequences can be inspected with GNU objdump.

```sh
objdump -d -Mintel --start-address=0x5822850 --stop-address=0x5822904 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5963a10 --stop-address=0x5963a9e artifacts/node/115/hl-node
```

The [release consumer](probe.rs) linked against the original crate
returned `Ok(())` and zero for the second call. Its plain `+=` only
checked the carry when the build enabled overflow checks. Using
`strict_add` checks that same addition before assignment, including
when downstream crates choose an unchecked release profile. Changing
the crate's own Cargo profile would leave the dependency case open.
The library's default fallible API and both allocation paths are unchanged.

## Two failure contracts

| Failure | Default writer | Feature `node115-writers` |
| --- | --- | --- |
| Counter overflow | `Other("size overflow")` | panic with `attempt to add with overflow` |
| Growth of an existing writer refused | `Other("allocation failed")` | allocation error handler, no return |
| Initial allocation in `encode_to_vec` refused | allocation error handler | allocation error handler |

Nine integration binaries expected only the default return path. The
[counter checks](../../../src/bincode-fork/tests/support/size.rs) now
require the exact result or panic payload. Rust's test harness unwinds
on panic so the tests can also inspect the counter. A separate optimized
consumer with `panic=abort` checks termination. The local panic location
is naturally different from the captured source location.

The [growth checks](../../../src/bincode-fork/tests/support/growth.rs)
delegate each write to the real `VecWriter`. For a refusal the allocator
returns null once, only on the specified request. It requires alignment
one, the full request sequence through that request, the committed
bytes and length at the write boundary, and the original capacity
(zero for an initial allocation or the old byte layout for reallocation).
A mismatch permits the request to succeed, making the test fail. The
observer reads initialized slices before the write. The allocator never
reads a raw buffer or allocates a trace.

The four encoder replays stop at the target's `0x141e264(1, size)`
call. Each opt-in refusal runs in a separate copy of the corresponding
single-test binary. On Linux the parent checks both SIGABRT and Rust's
exact allocation-failure line for the requested size. The Linux child
disables its own core dumps. A signal alone would also accept the four
wrong-row assertions in the [log](offline.log). They change the saved
marker, old capacity, first request and final request separately.
Only the unmodified control gets the allocation diagnostic. No attempt
is made to exhaust real memory.

## Evidence reused and replayed

| Static #115 vectors | Complete | Overflow | Growth refused |
| --- | ---: | ---: | ---: |
| [Scalar](../RE-005-i3907-scalar-encoder-emulation/vectors.tsv) | 464 | 108 | 104 |
| [Array and u32](../RE-005-i3907-array-encoder-emulation/vectors.tsv) | 673 | 380 | 208 |
| [Both byte orders](../RE-005-i3907-ordered-varint-emulation/vectors.tsv) | 1,012 | 0 | 360 |
| [Deque](../RE-005-i3907-deque-encoder-emulation/vectors.tsv) | 984 | 0 | 80 |
| Total | 3,133 | 488 | 752 |

Those four fixtures are unchanged. The [regression test](../../../tests/test_bincode_writer_failures_115.py)
regenerates them in memory against the authenticated input, exercises both
optimized writer modes and links the standalone probe. For these four sets a refusal may occur
on request one through five. Actual request sizes in these refusal rows
span 8 through 336 bytes. The tests also check partial writes of
parent, request and signed-deque values at each existing boundary.

## What remains after a full greeting fails

[The earlier greeting replay](../RE-005-i3907-greeting-encode-emulation/README.md)
recorded five failures in each copy. It set the returned length to zero on
a non-returning call. The Rust comparison let all allocations succeed,
then compared the requests through the refusal point. This left the
internal committed bytes and actual Rust termination untested.

[greeting.py](greeting.py) takes all 82 complete cases per copy and
refuses each encode allocation in turn. It uses the original harness
and checks the GOT bindings, target digest, input vector digest, decode
calls, complete growth trace so far, and alignment and size passed to the
allocation handler. On the growth path it reads the live vector at
`ENC + 0x10` in the interpreter, checks the allocation against the
test arena and compares every initialized byte with the corresponding
prefix of the successful output. No returned bytes are inferred from
a successful run. Both copies leave the 32-byte result area untouched
in every refusal.

| Path | Entries | Refusal points per copy | Nonempty live prefixes |
| --- | --- | ---: | ---: |
| Exact initial buffer | `0x232b860`, `0x58238a0` | 41 | 0 |
| Growing writer | `0x2cd6de0`, `0x5820410` | 231 | 190 |

The two copies independently produce the same [272 rows](greeting.tsv).
These include the original five, and count eight rotated map inputs
as separate physical layouts. Each row's zero-based index selects the
corresponding successful row within one copy, with earlier failures
filtered out. The original vectors supply the wire input and the
normalized successful output. The Rust test uses the same logical map,
independent of its physical rotation, as in the original comparison.
The two-pass constructor allocates before `VecWriter::write` in both
modes. All 41 failures must terminate in both. The remaining 231 use
the ordinary writer distinction. They include request numbers up to
12. The allocation sizes across these cases range from 1 to 131,084.

In case 12 the growth trace is 8, 304, 608. Refusing the third leaves
304 bytes on the writer and none in the result. In case 20 refusing
the second growth leaves the eight bytes `00 03 30 3d 4a fb 34 12`.
A control changes the minimum growth request from 8 to 4 in each
interpreter copy. The very first refusal must detect the mismatch.

## Reproduce

Run from the repository root with Linux x86-64, rustc 1.95.0, Python
3.12 and Capstone 5.0.7. The crate's dependencies are local and locked.
The Python regression explicitly disables release overflow checks.

```sh
p=research/work-items/RE-005-i3907-writer-failure-contracts
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_bincode_writer_failures_115.py
for profile in '' '--release'; do
  for mode in '' '--all-features'; do
    cargo +1.95.0 test --locked --offline --no-fail-fast \
      --manifest-path src/bincode-fork/Cargo.toml $profile $mode
  done
done
```

For the before/after consumer use the same probe source and set `src`
to a separate copy of the reference revision's `src` directory or the
current `src`. Use a fresh output directory for each build.

```sh
src=src
t=$(mktemp -d)
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false cargo +1.95.0 build \
  --offline --locked --release --features node115-writers \
  --target-dir "$t" --manifest-path "$src/bincode-fork/Cargo.toml"
rustc +1.95.0 --edition=2024 -Cpanic=abort -Copt-level=3 -Coverflow-checks=no \
  --cfg 'feature="node115-writers"' --extern "bincode_fork=$t/release/libbincode_fork.rlib" \
  -L "dependency=$t/release/deps" "$p/probe.rs" -o "$t/probe"
"$t/probe"
```

Replay the greeting states separately with `python3 -B "$p/greeting.py"`.
The original generation used `--write`. The normal command checks
all the rows without writing them.

The fixed probe intentionally aborts after the exact-fit line. See
[offline.log](offline.log) for both results. The local signal and
diagnostic characterize this Rust runtime. The capture establishes
the call boundary and committed state only. This adds no byte windows,
allocator implementation claim or acceptance-gate change. The next
comparison is the upstream decoder's allocation behavior before the
encode phase. The refusal index in this packet starts after decoding.
