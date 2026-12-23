# RE-007 · #3913 · Unwind records for three fee discounts

Can the registered fee calculations reproduce the consecutive frame description
entries (FDEs) at `0xe511d4..0xe512d0`? **All three do after address placement.**
Of 252 FDE bytes, 231 agree raw. The shared 24-byte common information entry
(CIE) agrees raw. This is a partial static result for `fees`. No gate or registry change.

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. The shared checkout moved to
`fb4f397ddf1f5141c760ade4036d4f99407dc2b3` for validation. The relevant Rust,
registry and unwind inputs were unchanged. Local `origin/main` at
`4777e4091375cc1917d6a0fa6e9704853f30d3d7` and the base report 402 fees
windows / 390,446 bytes. No network or hosted PR check.

## Evidence

Change types: non-ui

Proof of change: The [fees unwind results](../RE-004-node115-fees-unwind/results.tsv)
mark all three starts `not-bound` (lines 69, 70 and 73). The
[bulk open list](../RE-002-node115-unwind-comparison/open.tsv) lists the first
two under `other-build` and the third under `not-built`. [Raw records](records.json)
now bind each entire Rust function to an ELF range and an actual object FDE.
All target coordinates are unrebased ELF VAs with exclusive ends.

| Inferred Rust role and target range | Code equal raw | Object FDE offset | Target FDE VA | FDE raw | Placed |
|---|---:|---:|---:|---:|---:|
| Incremental discount `0x3c154d0..0x3c15802` | 769/818 | `0xa0` | `0xe511d4` | 89/96 | 96/96 |
| Referrer fraction `0x3c15810..0x3c15b93` | 861/899 | `0x50` | `0xe51234` | 73/80 | 80/80 |
| Active discount `0x3c17390..0x3c17590` | 497/512 | `0x14c` | `0xe51284` | 69/76 | 76/76 |

Test results: Two clean builds produced identical object pairs and identical
LLD shared objects. All 288 mutations failed verification. The coordinator
handles repository-wide checks. This packet requests no code coverage credit.

Runtime logs: [Offline run](validation.log) and [comparison data](records.json)
include the digest, commands, toolchain, input hashes, original and compiled
records, relocation fields, instruction bytes, differences and controls.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.14.10, Capstone
5.0.7 and the installed Rust 1.95.0 toolchain (LLVM and LLD 22.1.2).

```sh
set -eu
p=research/work-items/RE-007-node115-i3913-pair-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 python3 -B "$p/verify.py"
cmp work/i3913-pair-b/records.json "$p/records.json"
```

[verify.py](verify.py) builds the existing MIT [probe](../RE-004-node115-stake-delta/probe.rs)
directly with rustc in its directory. Its three modules are in
[src/node115-fees](../../../src/node115-fees/src). There are no Cargo dependencies
for this probe. Each sequential build invokes the toolchain's `rust-lld -flavor gnu
--threads=1 -shared --eh-frame-hdr -o fees.so *.o` in a fresh scratch directory
with object names sorted. Only files under `work/i3913-pair-b` are generated.
The node and built outputs are parsed statically. Neither is run.

## Implementation and observations

The [fees registry](../../byte-windows/fp-fees.json) supplies the three code
hash pairs. The output pins each selected row as sorted compact JSON so
unrelated registrations do not invalidate the replay. The first two use [stake-delta](../RE-004-node115-stake-delta/records.json).
The third uses the [unplaced candidate](../RE-004-node115-referral-volume/matched.json)
and reproduces the current 504/512 wave2 candidate hash after placing the
first two calls. The verifier checks complete STT_FUNC sections, 13, 10 and 4
four-byte RELA fields (addend −4) and every target instruction byte using
previously established destinations. This binds the records without claiming
new helper identity. In `binding.fields` each row gives offset, type, symbol
index, addend and prior destination VA.

The two caller FDEs at `0x124341c` and `0x1243470` cover
`0x3c15ba0..0x3c16675` and `0x3c16680..0x3c17390`. Full linear disassembly
of those ranges gives 2, 2 and 5 RIP-relative indirect calls through
`0x64e9638`, `0x64e9640` and `0x64e6da8`. Each slot has one
R_X86_64_RELATIVE relocation to the corresponding row above. The `incoming`
tuples give caller start, caller FDE, site and raw instruction.

Each object FDE has exactly one R_X86_64_PC32 relocation at +8 to the
function section with addend zero. Its CIE at object offset 0 matches
`0xca6ed8..0xca6ef0`, version 1, `zR`, PC-relative signed 32-bit encoding,
no personality or LSDA. The verifier uses the first FDE address from
`.eh_frame_hdr`, orders the three records by target code VA and advances
by compiled lengths. Both following addresses agree with their header rows.
For record address F, CIE address C and function address S, the only fields
recalculated are the backward distance `F + 4 - C` at +4 and displacement
`S - (F + 8)` at +8, each four bytes. No masks or trimming. Raw differences
against either build form occur at offsets 4, 5, 6, 8, 9, 10 and 11 per record.
The same calculations reproduce the actual LLD records at their own addresses.

The call frame instructions agree through padding. Across all 12 internal
calls the decoded canonical frame address is RSP + 160 in the first function
and RSP + 144 in the other two, consistent with six pushes followed by
`sub rsp,0x68` or `sub rsp,0x58`. Saved RBP, R15, R14, R13, R12 and RBX
are at −16 through −56 in eight-byte steps. The first function's early return
at `0x3c154d6` precedes the pushes. Its CFI restores the full frame at
`0x3c15665` after the later return, covering the call at `0x3c15671`.
The verifier checks CFI transitions against instruction boundaries and
RSP + 8 at each return. The `calls` tuples give VA, bytes and CFA offset.

## Controls and limits

Each low-bit flip in the compiled CIE and three FDEs (276 positions), plus
each low-bit flip in the offset, type, symbol and addend of each FDE relocation
(12 positions), is rejected by replaying object binding and comparison in memory.

Placement assumes the observed three-record order and first address. The
standalone link orders the first two differently and leaves external symbols
unresolved. Original linker order, lookup and iterator implementations, overflow
reporting, runtime unwinding and whole-ELF identity remain open. No additional
LSDA coverage follows from these three `zR` records. The next question is whether
the two fee calculators reproduce their own `zPLR` records and landing pads once
their compiled extents match. New packet code and text are MIT.
