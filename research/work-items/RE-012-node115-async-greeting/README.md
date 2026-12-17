# RE-012 | Does the typed TCP poll return a frame length?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the
[frame reader](../RE-012-node115-frame-read/README.md).
The [typed reader](../../../src/net-utils/src/tcp/typed.rs) connects the
existing [greeting](../RE-012-node115-gossip-tcp-greeting/README.md)
to Stream and adds typed replies to Client. The entry point is in
[tcp.rs](../../../src/net-utils/src/tcp.rs). The two plain Stream methods
share the same no-op alert handler in
[asynchronous.rs](../../../src/net-utils/src/tcp/asynchronous.rs).

## Result layout

At `0x2b79fb8` the poll stores R13 at result+8 even on success. The
[earlier result analysis](../RE-001-node115-tcp-typed-result-boundary/README.md)
identifies the value in R13 as the length of the decoded frame buffer.
A Rust future returning just `Result<TcpGreeting>` reproduces the entire
627-byte poll after relocation masking, including that store. Consequently
the store alone cannot establish a second return value. The reconstructed
API exposes the greeting. This inference does not uniquely identify the
original Rust type.

[Records](records.json) retain 25 call sites, 30 instruction spans,
18 RIP references, five literal ranges, five source coordinates and the
argument initializer. The two callers give independent checks on the API.

* Starting at `0x2acd44e` and `0x2ad14ac` both set Q = owner+0x2228,
  limit 1000 at Q+0x20, stream at +0x268, header timer 1 at +0x270
  and zero state and decode mode at +0x279 and +0x27a. Both call
  `0x2b79e30`. The state table at `0x604c9c` selects poll offsets
  43, 474, 461 and 117. The two panic references name tcp/read.rs
  at 19:110. The rebuilt file coordinate is distinct.
* At the first entry the limit moves to +0x28, decode mode to +0x278
  and description to +0. The frame future begins at +0x30.
  `0x2b79eb1` calls `0x2b788e0`. Its first word 0x8000000000000001
  produces output tag 2 and state 3. With 0x8000000000000000, R13
  becomes the error word. No typed decode runs on that branch.
* The decode call at `0x2b79f70` receives the buffer pointer, R13,
  saved limit, mode and description. Success tag 0x12 yields two
  bytes and outer tag zero. Other tags reach `0x2b7a0b0` and replace
  R13 with its result. The nonempty allocation is released.
* Both callers spill the extra word to rsp+0x18 before branching.
  Error paths load it at `0x2acd5c6` and `0x2ad15c9` for `0x1456ae0`.
  Success blocks at `0x2acd7b5` and `0x2ad16b4` mask the two payload
  bytes to one bit and store them to owner+0x2206 and +0x2207.
  Neither success block needs a length. Other application users
  remain outside this result.

## Decode context and errors

At `0x2700041` zero takes the direct path. At `0x27000d1` the slice
reader has the original limit, an enabled limit tag and zero charge.
All three calls at `0x27000fc`, `0x2700195` and `0x27003df` reach
`0x2ce1590`. The successful direct path compares the remaining size
against the input at `0x2700118`. A suffix is allowed. See the
[typed prefix analysis](../RE-012-node115-tcp-typed-prefix/README.md)
for the scalar charges and discriminants.

Nonzero mode reaches `0x2451fc0`. The RPC site sets the saved mode
to one at `0x59f8024..0x59f808f`. It reaches `0x5860e10` after the
frame timer, then `0x4e48760` and `0x5a9efc0`. Both mode checks lead
to the same 65-byte Tokio diagnostic at `0x5ee2bb` and `0x93bdd4`.
The reconstruction uses block_in_place. Callers inside Tokio need a
multithread runtime for that branch.

After clock subtraction at `0x27002a8` and `0x5860ea3` the original
mode gates a second effect. Nonzero mode checks the once state at
`0x64f01d8`. Both slow paths use cell `0x64f01c0`, the same closure
table and `0x5c87d50`. They rejoin without loading the cached value.
The cell points to `0x1568de0`. Its complete body hash agrees with the
[RE-005 argument selection analysis](../RE-005-node115-build-mode-arg-selection/README.md).
The implementation forces the existing
[argument summary](../../../src/node115-base/src/build_mode.rs) after
blocking decode. No elapsed-time reporting is visible on these paths.

Both error conversions use DecodeError Display through slot
`0x64e1940` to `0x1609a70`, which references Debug at `0x16087a0`.
Direct Debug in the closure differed at byte 16. The two static format
strings include different prefixes. The client closes on a typed
decode error. A successful reply leaves the connection open.

## Reader state

The direct call at `0x27000fc` passes a reader based at rsp+0x40.
The mode is at +0, limit at +8, pointer at +0x10, length at +0x18
and charged bytes at +0x20. The bool and both tag reads test a
32-bit mode against 1. At `0x2ce15a8` the charge cannot advance from
u64::MAX. At `0x2cd79ca` a tag cannot advance from a count above
u64::MAX minus four. Overflow returns without storing. An addition
that fits is stored even if the limit check then fails. Neither
failure advances the input.

In the original [shared codec](../../../src/bincode-fork/src/de.rs),
a 24-byte runtime configuration blocked reconstruction of the observed
slice layout. This was visible in both the old compiled displacements
and the failing layout test. The internal 16-byte configuration keeps
the public options and puts the endian and integer format flags in
the gap after the mode. Those flag positions are a local representation
choice. The observed specialization uses little-endian varints.
The three reader functions in the eight-unit build now access
the observed offsets. The actual scalar helper still has a dynamic
format branch and spans 429 bytes against 243. The separate
[scalar reconstruction](../RE-005-node115-bincode-fork-cross-cgu-identity/README.md)
already covers that target. The integrated negative is retained.

[Trials](trials.json) include the earlier compiled wrapper and greeting
using the 24-byte configuration. The earlier
[greeting formatter packet](../RE-012-node115-gossip-tcp-greeting/README.md)
also retains its historical decoder. To reproduce that exact negative,
stage the current Cargo sources and locks for net-utils and bincode-fork
under an ignored tree with the other src directories symlinked to this
checkout. Restore only src/bincode-fork/src/de.rs there with
`git show 043140db1f03cf49f10d462436a5f385ad28abb3:src/bincode-fork/src/de.rs`.
Run the earlier build script inside the tree and its verifier from this
checkout. This retains the prior evidence and the updated transport
comparison separately.

## Byte comparisons

| Target | Role | Driver codegen units | Bytes | Equal before masking |
| --- | --- | ---: | ---: | ---: |
| 0x2b79e30 | Typed TCP poll | 8 | 627 | 550 |
| 0x2b7a0b0 | Listener conversion | 1 | 144 | 112 |
| 0x5ab25f0 | RPC conversion | 1 | 144 | 116 |
| 0x2ac3470 | Frame cancellation | 8 | 121 | 101 |
| 0x2b41590, 0x5aa9050 | anyhow formatting | 1 | 116 | 93 |
| 0x2ab3d30, 0x5a4c4c0 | DecodeError cleanup | 1 | 92 | 77 |

The first three entries are first-party. The five remaining targets
are core and anyhow dependencies. Eight distinct complete FDEs use five
distinct unrelocated code sequences. Pairs with identical object code
have separately checked destinations. Every comparison uses a complete
STT_FUNC. The mask covers only 51 four-byte PC32, PLT32 or GOTPCREL
fields. All 1,040 other bytes match. The replay flips a bit at every
unmasked position and redirects each operand independently. All of
these changes are detected. No whole raw body is equal.

[Raw object bytes](rebuilt.hex) include all alternate extents and five
supporting comparisons. The eight-unit build calls a 91-byte conversion
where the node has 144 bytes. The one-unit poll has 616 bytes and omits
the description setup. The 1,473-byte common decoder has 563 and 2,596
byte candidates. The 414-byte greeting decoder yields 350 bytes and
the frame reader 4,901 against 5,454. I/O error cleanup and owned String
construction also differ. These remain in the records. Additional
[negative trials](trials.json) retain the direct Debug attempt and the
decoder before restoring the lazy initialization. The compiler settings
are experiments. They do not establish a single matching build.

The driver uses TcpGreeting to instantiate a concrete generic client
error path. The actual RPC reply schema, whole RPC caller, full Tokio
and allocator call graph, alert delivery, original source paths, data,
unwind and linked layout remain open. The common decode wrapper and
greeting instance are cross-component comparisons.
Both unequal extents are listed under the specialized TCP path.
There is no complete transport function count or change to identity.

## Reproduce

The [driver](src/main.rs) takes poll and drop pointers for inspection.
It never runs the futures. Rust 1.95.0 with LLVM 22.1.2, Linux x86-64,
Python 3.14.10 and GNU objdump 2.47. Static disassembly used
`-d -Mintel --no-show-raw-insn` over each selected FDE. Run from
the repository with cached dependencies.

```sh
p=research/work-items/RE-012-node115-async-greeting
for n in 8 1; do
  CARGO_TARGET_DIR="work/greeting-$n" RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --offline \
    --release --locked -- -Ccodegen-units="$n"
done
python3 -B "$p/replay.py" work/greeting-8 work/greeting-1
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml \
  --features tcp-client --test tcp_typed
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/bincode-fork/Cargo.toml
python3 -B -m unittest tests.test_bincode_fork_115
python3 -B -m unittest tests.test_build_mode_arg_selection tests.test_lu_lazylock_global_static
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) covers 45 default tests and 121 all-feature tests in each of debug and release. The separate broad [earlier run](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates this work.
- Proof of change: [Regressions](../../../src/net-utils/tests/tcp_typed.rs) cover timed partial headers, 1000 versus 1001 on the wire, codec limits 8 and 9, truncated compressed output, invalid fields, a suffix, a second frame, the blocking cache effect and loopback reply handling. The cache test failed on the same input before restoration. The first test trials reused traffic keys across fixtures. Separate ports fix this. Full-suite verification was also blocked by an unrelated third row in the process-wide compression drain while a client test compressed a frame. The [drain test](../../../src/net-utils/src/tcp/asynchronous/reporting.rs) now runs alone in a child test process. No production registry change. No captured executable, chain action, public connection, hosted CI or container run.
- Runtime logs: [Local checks](validation.txt) include build commands, comparisons, negative controls, prior replays, scoped checks and synthetic tests. See [raw objects](rebuilt.hex), [records](records.json) and [earlier mismatches](trials.json).
