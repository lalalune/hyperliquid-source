# RE-002 #3929 · Shared allocation and dispatch in #115 forks

Linux x86-64 node #115, ELF virtual addresses before PIE bias, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence baseline `b7afab26968638c5f50e58fd5f8796fe725a398a`.

## Does one allocator binding extend across all eight fork directories?

Yes for sized deallocation in this sample. The fee-history Rust object names
`_rjem_malloc` at +0xdc and `_rjem_sdallocx` at +0x2d5. Its #115 counterpart
at 0x2355610 uses GOT slots 0x64df480 and 0x64df4a0. R_X86_64_RELATIVE
binds them to FDE starts 0x6355830 and 0x635de30. Keeping those two witness
fields masked predicts six separate fields in hardfork insertion and RPC error
handling, including the separate wave 6 compilation. The slot sharing is
observed. The jemalloc names are inferred from the matching probe ABI.

Across 382 fork Location/FDE memberships, 152 have a RIP-relative call or jump
through the first slot, 117 through the second and 92 through both. All eight
groups use the second. The sole chainspec and RPC server members lack a
direct first-slot hit. See [offline.log](offline.log) for each group. This
does not exclude register-indirect calls, inlined paths or other allocators.

The scan checks all 47 inventory paths against relocated Rust Location records,
finds RIP-relative LEA candidates in .text and decodes their enclosing FDEs
from the start. Each range is checked against the actual .eh_frame PC-relative
start, CIE reference and length. Calls are counted once per slot per membership.
Co-occurrence does not prove path reachability or ownership of a generic body.
The group sizes reproduce the [closure audit](../RE-002-i3929-zforks-closure-and-license-audit/)
denominators. Its README reports 180 matches and its JSON 193. Neither
numerator is used here.

## Placement candidates for the coordinator

[placed.bin](placed.bin) concatenates compiler sections in the order below.
These are upgrades to existing wave 5 and 6 IDs, with zero new extent.
All lengths and offsets in the table are decimal except ELF addresses.

| ELF start | File offset | Bytes | Equal before | Equal after | Placed fields |
|---|---:|---:|---:|---:|---:|
| 0x2355610 | 0 | 737 | 701 | 713 | 3/9 |
| 0x35bdb30 | 737 | 240 | 236 | 240 | 1/1 |
| 0x5bd51a0 | 977 | 1224 | 1165 | 1186 | 7/18 |
| 0x5bda990 | 2201 | 301 | 261 | 283 | 7/14 |
| 0x5bee150 | 2502 | 222 | 196 | 210 | 4/8 |
| 0x5bee3b0 | 2724 | 222 | 196 | 222 | 8/8 |

The [archive replay](../RE-002-node115-fork-reader-replay/) baseline of
2,755/2,946 raw bytes rises to 2,854. The 30 placements remove 120 masked
bytes, of which 21 were already equal. Only the rust-alloc BTree search
(0x35bdb30, imported memcmp) and vendored REVM shim (0x5bee3b0, peer-assisted)
reach full equality. Four others retain 28 four-byte masks. The log records
hex field offset, observed destination, prediction basis, residual offsets
and candidate SHA-256 for each. Retain original relocation metadata for
residuals. No registry or gate edits.

* Match complete rebuilt sections and RELA geometry against the original
  [wave 5](../RE-002-i3929-zforks-byte-matches-wave5/) and
  [wave 6](../RE-002-i3929-zforks-byte-matches-wave6/) records. Ignore only
  the varying LLVM suffix in symbol lookup. Decode all six bodies and check
  local jump destinations against instruction boundaries.
* Compute signed disp32 as destination minus field VA minus four for PC32,
  PLT32 and GOTPCREL. Resolve imports by dynsym and PLT jump slots, unique
  literals by compiled data, and unique fork Locations by the prior packet's
  path, line and column. Location placements use target metadata because
  probe filenames and coordinates differ. They do not establish source identity.
* The two REVM bodies have identical compiler bytes and operand references.
  Their 40-byte trait table at 0x64c0060 has header (0,8,8). Rebuilt
  R_X86_64_64 entries at +24 and +32 order the shim before the force closure,
  agreeing with both target RELATIVE entries. For the shim only, use the
  closure as witness for the four otherwise open destinations, including
  the nonunique std once Location and the external decompression call.
  This predicts displacements across functions without establishing callee
  identity. The closure retains all four masks. Other residuals include
  helper calls, name tables, allocator witnesses and vtables.
* Controls reject a swapped target method pair and one low-bit corruption
  at each of 30 placed fields. The comparison ignores only residual ranges.

## Build limits

The [vendor inventory](../RE-002-node115-vendor-inventory/) and
[build provenance](../RE-002-build-provenance/) agree on the input digest.
The .comment rustc stamp matches 1.95.0 (59807616e 2026-04-14).
The probes use this compiler, ThinLTO, 16 CGUs, opt-level 3 and checked
overflow. These are sufficient probe settings. They cannot settle the
private patch analysis's lto=false claim or recover a Cargo lock. The
independent MIT probes use stubs and unresolved externals. No compiled
executable is run. Local src/bincode-fork 0.1.0 is a reconstruction version.
No upstream bincode, Hyper/TLS, Reth or REVM revision follows from shared
slots or filenames. Next check the open RPC helpers against independent
compiled callee sections before placing those calls.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3. Commands below run from the root.
The log pins source hashes and tool versions. build.sh lists exact compiler
commands. The initial capture uses --emit for work/forks-placed.bin.

Proof of change: Six complete rebuilt sections, 30/58 predicted fields,
99 additional equal bytes and two full comparisons after placement.

Runtime logs: [RE-002 offline replay](offline.log), static only.

```sh
make doctor
make verify
make reproduce
p=research/work-items/RE-002-node115-whole-dep-forks-proof
python3 "$p/verify.py" >work/forks-replay.log
cmp "$p/offline.log" work/forks-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
