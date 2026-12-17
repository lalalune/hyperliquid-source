# RE-001 / #11358 / #3929: plain-table varint data access

Component: storage. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/coordinator snapshot: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`.
Only this new packet is changed. No acceptance gate or numerical completion
credit is requested. Independently authored Rust and harnesses are MIT.

## Bounded question and novelty

Recover the complete normal-return semantics of the plain-table data access
primitive at ELF VA `[0x619a120, 0x619a1fc)`, including read failure versus
malformed encoding, output mutation, and read extent. The existing vendor census
identifies this body as `rocksdb::PlainTableFileReader::ReadVarint32NonMmap`
from RocksDB 8.1.1. It was a native dependency match, not a Rust reconstruction.
A pre-edit search of packet READMEs found no `619a120` or
`ReadVarint32NonMmap` recovery. Existing varint32, BlockHandle, SST index value,
and tracer packets were inspected and are not claimed again. The new work is
this reader's request/output contract and its independently compiled Rust
candidate. No claim is made about unmerged work outside this snapshot.

## Observations from the target

`target.objdump.txt` records every instruction in the 220-byte FDE. `replay.py`
parses the actual `.eh_frame`, verifies that exact range and body SHA-256, and
checks all three direct calls. Coordinates are ELF virtual addresses, mapped
through ELF sections; nearest-symbol objdump decorations are not function names.

- `0x619a15c..0x619a163`: read a u32 end offset at `file_info + 0x18`,
  subtract the u32 requested offset, and cap the unsigned result at six.
- `0x619a167..0x619a177`: a nonzero byte at `file_info + 0` takes the mapped
  path, using the base pointer at `+8`, without calling a reader.
- `0x619a1e3`: otherwise call `0x6199d00` with the original offset, capped
  length and a temporary `{pointer,length}` Slice. False skips all output
  stores and returns false. The local licensed header confirms this is
  `ReadNonMmap`; its cache/disk implementation is an explicit dependency seam.
- `0x619a17f..0x619a189`: a nonempty slice with a clear high bit uses the
  one-byte fast path. `0x619a1d0` stores the byte value, then stores count one.
- `0x619a191`: otherwise call varint32 fallback `0x61bd4f0`. Its complete
  75-byte body is retained in `dependency.objdump.txt` for fresh validation:
  no output store until a terminal byte, maximum five groups, u32 shifts.
- `0x619a196..0x619a1aa`: a null decode pointer stores count zero, but the
  reader still returns true. A nonnull pointer stores the consumed distance.
  The fallback leaves the previous output value untouched on failure.
- `0x619a1f7`: stack-canary failure calls `__stack_chk_fail`; this platform
  instrumentation is not implemented by the semantic candidate.

Fresh FDE-boundary-decoded direct callers are `0x619a75e`, `0x619acf0`,
`0x619b1fb`, and `0x619b9a5`; containing ranges are in `replay.json`.
The scan covers E8 direct calls in `.text`, not indirect references. Caller
bodies and storage-format selection are not reconstructed here.

## Implementation, assumptions and comparisons

`candidate.rs::plain_varint_read` expresses all normal return paths in safe
Rust, with readable bytes and injectable read success in place of a C++ object
and real IO. It preserves u32 subtraction, the six-byte request, the five-byte
varint limit, and both output values on a failed read. A malformed varint
returns true with zero consumed bytes. Noncanonical encodings are accepted;
terminal high bits in group five truncate to u32, as the binary shifts show.
This is compatibility reconstruction, not an input-validation policy change.

The precondition is `offset <= end <= readable data length`, valid separate
output references and a successful read returning exactly its requested range.
Aliasing, invalid pointers and malformed reader metadata are not assigned
invented target behavior. The Rust wrapper's slice bounds assertion is a
harness restriction. The read adapter does not reproduce caches, allocation,
status objects, short IO or filesystem errors beyond injected failure.

The reference executable compiles three **unchanged function definitions**
extracted at replay time from the pinned, local, licensed RocksDB sources:
`ReadVarint32NonMmap`, `GetVarint32Ptr`, and `GetVarint32PtrFallback`.
MIT declaration/IO adapters surround those definitions. Original RocksDB code
retains its Apache-2.0/GPLv2 licensing; the selected reference use is Apache-2.0,
with the original license in the vendor tree. No inferred proprietary source
is copied. `replay.json` records hashes; replay rejects changes to these inputs.
There are no Cargo dependencies, so rustc builds directly without a fabricated
Cargo graph or lockfile. No artifact binary is executed or transplanted.

The replay checks 69,581 deterministic cases against that compiled reference,
including every one- and two-byte input, longer continuation/termination
boundaries, random byte data, shifted offsets, ignored trailing data, both
mapped/read branches, and injected read failures. Nine explicit golden controls
independently assert the key output rules. Four compiled Rust mutations must
produce differences: five-byte read window, wrong read-failure return, stale
count after malformed input, and rejecting high terminal bits. Results and
raw golden output rows are in `replay.json`; all differential output is hashed.

Two Rust executable builds are byte-identical. The actual compiled candidate
function has 264 bytes versus the target's 220; raw comparison is unequal,
with **no normalization masks**. The candidate uses a safe Rust ABI and an IO
adapter, not the original C++ ABI/layout. This is a complete normal-return
semantic recovery under the stated dependency contract, not machine-code,
whole-ELF, RocksDB-backend or checkpoint-restoration equivalence.

## Reproduce

From the repository root (no arguments):

```sh
python3 research/work-items/RE-001-i11358-w11n5-plain-varint-read/replay.py
```

It also resolves paths independently of the current directory. Python requires
local pyelftools and Capstone. Builds use `rustc --edition=2021 -C opt-level=2
-C panic=abort` and `g++ -std=c++17 -O2`; exact versions are in `replay.json`.
Temporary builds are inside this packet and deleted on completion. Only newly
compiled offline probes execute. Replay validates the target digest, FDE,
call edges, source hashes, reference results, mutation controls and compiled
candidate extent, then emits JSON. Static objdump commands used (trailing whitespace removed in retained text):

```sh
objdump -d --start-address=0x619a120 --stop-address=0x619a1fc artifacts/node/115/hl-node
objdump -d --start-address=0x61bd4f0 --stop-address=0x61bd53b artifacts/node/115/hl-node
```

## Results and remaining work

See `checks.txt` for repository checks and `replay.json` for focused results.
No shared generated catalogue or previous evidence was edited. Next bounded
question: recover the concrete `ReadNonMmap` buffer-selection and failure-state
contract at `0x6199d00`, then replace the adapter with a separately validated
reader. Full data-access and checkpoint integration remain open.

Ownership cross-check: replay additionally compares the archived licensed
native census body to the target after masking exactly four existing 4-byte
relocations at offsets 22, 114, 196 and 216. This validates the earlier
source/body identification; it is not a normalized match for the new Rust
candidate. These separate results are explicitly labeled in `replay.json`.
