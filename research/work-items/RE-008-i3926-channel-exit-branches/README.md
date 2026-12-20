# RE-008 #3926 | Which comparisons stop the last channel owner?

All three channel cleanups that missed by two bytes in the
[server queue comparison](../RE-008-node115-server-queues/) now match
in full. The final crate uses **one codegen unit**. Rebuilding the
same Rust source with sixteen reproduces the paired threshold and branch
differences at all three sites. The control exits on exactly the same
set of bit patterns. Changing either instruction alone changes that set.

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f475e4cdb31d9888be4715c42ff04247ff0e11ec`. Addresses are ELF VAs.
This is partial evidence for the consensus server. Register the 594
bytes as vendored Tokio code under the foundation allocation. No
first-party byte or acceptance gate change.

## What the cleanup owns

The two consensus server parents call the metered queue constructors.
The execution state constructor also serves two other call sites.
[The original caller check](../RE-008-node115-server-queues/compare.py)
decodes the labels and confirms 19 direct calls to those constructors
and the selected cleanup routines. Each 514-byte constructor encodes
a block size of 32 payloads plus 32 bytes and points at the corresponding
cleanup through the call at +0x1ef.

| Queue | Width | Block bytes | Constructor | Cleanup | Pop | Release |
| --- | ---: | ---: | --- | --- | --- | --- |
| execution state | 176 | 5,664 | 0x2cee660 | 0x2c90380 | 0x2cce960 | 0x2ca03a0 |
| in msg | 64 | 2,080 | 0x2cee870 | 0x2c8e400 | 0x2cceb30 | 0x2c995f0 |
| out msg | 376 | 12,064 | 0x2ceec90 | 0x2c8e830 | 0x2cceea0 | 0x2c99f50 |

The pop and payload-release calls are predicted from separate receiver
bodies at 0x2cd9850, 0x2cda410 and 0x2cd9d00. Each has direct-call
displacements at +250 and +280. The other three fields name sized
deallocation, unwind resume and the cleanup panic. The checker follows
both GOT slots and the PLT import.

The [probe](channel.rs) uses the [batch 17 message layouts](../RE-008-node115-consensus-identity-batch-17/source/messages.rs).
PeerView, Task and Message represent the three widths. A transparent
wrapper keeps the destructor out of line. Its opaque argument stops the
compiler from assuming properties of a particular payload destructor.
The wrapper actually releases its field. No instructions, branch
constants or comparison operands are supplied to the compiler.

## Bounds and counterexamples

Let H be 2^63. The intervals use unsigned bit patterns. The first
comparison is signed and the other two are unsigned.

| Cleanup | Captured and one unit | Sixteen units | Exit interval | Control offsets |
| --- | --- | --- | --- | --- |
| 0x2c90380 | jle H+1 | jl H+2 | [H, H+2) | 38, 66 |
| 0x2c8e400 | jae H+4 | ja H+3 | [H+4, 2^64) | 35, 66 |
| 0x2c8e830 | jae H+8 | ja H+7 | [H+8, 2^64) | 40, 67 |

[verify_channels.py](verify_channels.py) checks the instructions
and derives each interval from its opcode and 64-bit limit. Both
one-byte substitutions for every row fail the interval check.
For example, the earlier nine-option candidate compares against H+8
but exits only above it. The target exits at H+8 as well.
The [sixteen-unit sections](split.bin) and their offsets are retained
as controls with no coverage.

[build.py](build.py) compiles the repository's Tokio 1.53.1 with only
the sync feature and pin-project-lite 0.2.19. It uses the locked
allocator dependencies of the [foundation probe](../RE-001-node115-foundation-occurrences/).
The messages crate uses two codegen units. Each final program uses
rustc 1.95.0 with ThinLTO, optimization level three and overflow
checks. The working configuration is a reproduction of these bodies.
It does not establish the original compiler settings or concrete types.

The test program and a second linked program without the tests produce
identical [object sections](bodies.bin) and [comparison records](records.json).
The 534 fixed bytes match. The 15 real relocation fields account for
the remaining 60 bytes. All three complete placements agree with the
captured code. Each local placement is also checked against its actual
linked image. The checks include the unwind instructions, personality,
exception data and 12 call-site ranges.

The three pop bodies match another 1,368 bytes already registered by
the [receiver comparison](../RE-002-node115-tokio-mpsc-receivers-link/).
The local objects agree with its unlinked hashes. Both programs and
the target reference the same source suffix, line 416 and column 45
of mpsc/list.rs. The sizes of the external payload releases differ
in the new link. They are 284/945, 560/622 and 318/451 bytes in table
order. The concrete payload destructor bodies, indirect waker targets
and whole-node correspondence remain outside this result.

## Verification

The [Rust tests](cases.rs) exercise the public unbounded channels
with the three representative types and synthetic drop counters.
They cover empty queues, both shutdown orders, partially consumed
queues, 31/32/33 and 63/64/65 elements, 129 elements, four controlled
panics during cleanup and a parked receiver. The tests establish
observable ownership and disposal behavior. The static comparison
establishes the individual machine-code boundaries.

Two earlier checks blocked the unwind regression run.

- The [earlier negative replay](../RE-008-node115-consensus-arcinner-2c8e830/)
  required that no registration ever cover 0x2c8e830. The new exact
  window triggered its overlap error. The replay now accepts a separate
  full match only after checking the pinned source, the original five
  operand locations and every placed byte. The three earlier negative
  results, hashes, binaries and comparisons are unchanged.
- The single-section controls in the [frame](../../../tests/test_fde_extents_duplicate_frame.py)
  and [exception](../../../tests/test_fde_extents_duplicate_except.py)
  tests both failed before parsing with `Expected ELF64 little-endian input`.
  Their shared builder returns a mutable bytearray. Both failures
  reproduced from the original files. Converting just the two valid
  inputs to bytes lets the parser examine them. The parser and duplicate
  rejection cases are unchanged.

The [regressions](../../../tests/test_channel_exit_branches_115.py)
also change every byte in turn, alter sizes and operand descriptions,
swap queue callees and try to register the earlier controls.

## Reproduce

Run at the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
a populated offline Cargo cache, Python 3.12, pyelftools and Capstone.
The captured image is only read. The test executable runs locally
without networking or a chain. [offline.log](offline.log) records the
observations. The non-test builds are inspected statically.

```sh
p=research/work-items/RE-008-i3926-channel-exit-branches
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -u "$p/build.py"
python3 -B tools/run_tests.py tests --only test_channel_exit_branches_115.py test_node115_consensus_arcinner_2c8e830.py test_fde_extents_duplicate_frame.py test_fde_extents_duplicate_except.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

Use `--write` only for regenerating both binary files and the JSON.
