# RE-008 #3928 · how does the proposal limit count submissions?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against the capture at def114e978adc02df0d29cac994c5baefd38d1a0.
The MIT batch-16 proposal packet compared the caller with a stand-in fold.
This packet follows its call into a separately compiled real Map::fold.

## Observations

All addresses are ELF VAs. In the 0x3c348b0 proposal FDE, 0x3c34c08
passes the iterator at rsp+96 and user at rsp+64. The initial count is
zero. After the call at 0x3c34c14 the caller checks the returned count
against the iterator length, loads 0x113 and branches past the error for
counts at most two. This is a focused incoming edge.

In the complete FDE [0x37bfea0,0x37c015c), tag 2 chooses two contiguous
spans with 160-byte stride and a value at +32. The other path traverses
a tree using the remaining length at iterator +64, child links at +0x6f0
and 128-byte values. Both paths converge at 0x37bfed9. The 16-byte
and four-byte loads at +100 and +116 are compared to the two parts
of the input address. The combined mask must be 0xffff to increment
the accumulator. The carry branch at 0x37bff0f leads to the overflow
panic. The full scan returns RSI in RAX at 0x37c0126.

## Interpretation and comparison

The limit applies to proposals matching all 20 proposer bytes.
The caller rejects a fourth submission when three already match. The
independent Rust probe uses the generic iterator adapted from the staking
unit-expiry packet without forcing next inline, projects values and
counts matching proposals. Other proposal fields are opaque. The compiler
keeps the counted fold separate. Six codegen units produced 682 bytes
with different tree initialization. Seven produced 700. The pinned
flags are sufficient here and do not establish original build provenance.

One new rust-core dependency window, zero new first-party windows.
676/700 positions agree raw. All 700 agree after applying the six actual
four-byte object relocations with addend -4. PC32 at offsets 660, 675,
688 binds Locations 0x646ebd8, 0x646eb90 and 0x646aa60. Each 24-byte
record, pointer relocation and path of the declared length is checked.
GOTPCREL at 666 and 694 resolves to 0x64df830 (unwrap failure) and at
681 to 0x64df520 (addition overflow). CFI agrees with the linked frame
after resolving its links and padding. No other equal-length FDE matches
outside the fields. The error callees, surrounding state, full caller
in this build, vtables, final linking and component denominator remain
open. No gate change. Next compare the full proposal caller using this
iterator in place of its explicit fold contract.

## Reproduce and controls

From the repository root on Linux x86-64 with Python 3, pyelftools,
binutils and rustc 1.95.0. Uses only the std sysroot. census.py imports
the MIT rlib reader in RE-008-staking-row208-3bcbc80/census.py.
census.json records the exact compiler invocation, raw and placed bytes,
input hashes, relocations, Location data, FDE and control bytes.
bodies.bin is the original STT_FUNC from the compiler archive.

~~~sh
p=research/work-items/RE-008-staking-proposal-count-37bfea0
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump -d -Mintel --start-address=0x3c348b0 --stop-address=0x3c34fd0 "$elf"
objdump -d -Mintel --start-address=0x37bfea0 --stop-address=0x37c015c "$elf"
python3 -B "$p/census.py" >work/proposal-count.log
cmp "$p/offline.log" work/proposal-count.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_node115_staking_identity_batch_16.py
~~~

Two builds agree. Each shifted destination, a shifted start, every
single-byte low-bit flip, truncation and extension fail comparison.
Moving the proposer to +96 preserves size and field offsets but changes
the two displacements at +61 and +74. Only the independent Rust bounds
program runs. Its 2,400 cases cover each mismatching address byte,
the two/three boundary, empty input, wrapped spans and multi-level trees.
