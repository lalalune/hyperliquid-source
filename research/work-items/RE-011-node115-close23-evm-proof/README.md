# RE-011 #3918 · Linux x86-64 node #115 · LOG0 through LOG4

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker close23-evm. Static offline dependency evidence for HyperEVM.
Replay base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1.

## Result for integration

The ten existing `node115-revm-optcfg-<hex start>` LOG rows in
[the optional configuration packet](../RE-002-i11389-revm-optional-cfg/README.md)
have 9,907/10,680 raw bytes equal. That comparison left 784 bytes masked.
The verifier checks every one of those 196 four-byte fields. It predicts
all 773 differing bytes with zero remaining differences, conditional on
sibling placements. Preserve the unlinked baseline. These are supplemental
linked comparisons for existing vendored-crates rows, zero new windows.

| LOG topics | Family B start | Family C start | Bytes each | Fields each | Placement source |
|---|---|---|---:|---:|---|
| 0 | 4330700 | 4f02c40 | 725 | 16 | LOG2 |
| 1 | 432fdf0 | 4f03d70 | 972 | 19 | LOG2 |
| 2 | 432f9a0 | 4f03460 | 1094 | 21 | LOG3 |
| 3 | 43309e0 | 4f038b0 | 1212 | 21 | LOG2 |
| 4 | 43301c0 | 4f02f20 | 1337 | 21 | LOG2 |

Using only LOG2 as calibration leaves eight disjoint test bodies, 8,492
bytes, 154 fields and 607 raw differences. The reverse check of LOG2 from
LOG3 adds 42 field checks. It shares the same placement constraints.
An internally consistent error across all siblings could survive.

## Evidence and interpretation

* The verifier reads actual .eh_frame ranges and LSDA pointers. It decodes
  three consumer FDEs through their stack copies of 256 relative pointers
  using imported memcpy, following the [prior consumer evidence](../RE-011-node115-whole-evm-proof/README.md).
  Slots a0 through a4 select the listed starts. Two templates share B.
  Every handler decodes completely and direct branches land on local
  instruction starts. This establishes static template binding only.
* The SHA-pinned MIT revm-interpreter 41.0.0 compiler sections and ELF
  relocation records come from the optional configuration packet above.
  No new compiler output or binary is embedded. Each LOG section is unique
  by length. The script checks its hash, every fixed byte, the prior raw
  difference offsets and the bijection between instruction fields and
  PC32 (2), PLT32 (4) or GOTPCREL (9) records. All addends are -4.
* For each sibling the signed field D at P implies S = P + D - A.
  Repeated references must agree by relocation type and full compiler
  symbol. At each distinct test address the expected signed value is
  S + A - P. No operand from the tested function supplies S. No executable
  bytes are rewritten. The log gives the maps and decimal field offsets.
* The families share malloc, memcpy, grow, resize, overflow and unwind
  references. They use different Log drop routines, callback vectors and
  copies of gas_params.rs and interpreter_types.rs Locations. The verifier
  checks helper extents and catalogue hashes, both dynamic imports,
  callback FDEs and the four file/line/column triples. The resize helper
  at 45244c0 has a 37.0.3 catalogue comparison. Its placement alone cannot
  establish the private source version. The Log name is a compiler-side
  inference. The target drop rows use LogData labels.
* Each field's low bit is independently flipped in an in-memory input
  copy. All 196 fail the field comparison. Each handler also rejects the
  other family's placement map. These checks run beyond the digest guard.

The live handler in `src/evm/src/interpreter.rs` uses a0..a4 for zero to
four topics, data and a journal append. This proof covers the dependency
bindings, leaving that implementation's gas and failure ordering, nested
helper identity, complete CFI/LSDA equality and runtime dispatch open.
An earlier independent TSTORE attempt at 4331640 produced a 141-byte
Vec-based Rust body versus 150 bytes with different branch and register
choices. No TSTORE credit.

## Scope and replay

At ef3b0818fe1b3f963df9f7fe05246c92dde32796 the gate remains 3/4.
The mapped packet's 1,130 owned extents have 1,064 EVM and 23 other
qualified exact-extent comparisons. 43 (205,617 bytes) remain unresolved,
including a risk overlap at 38dfb50. Independently, five dispatch templates
including defaults expose 486 distinct starts, 47 without qualified full
comparisons (55,038 bytes). These sets overlap. The three LtHash extent
mismatches remain. Neither set bounds private forks or outbound callees.
The scope option recomputes current counts separately as main evolves.

From repository root with Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32

```sh
set -eu
p=research/work-items/RE-011-node115-close23-evm-proof
python3 -B "$p/verify.py" >work/close23-replay.log
cmp "$p/offline.log" work/close23-replay.log
python3 -B "$p/verify.py" --scope
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only this README, verifier, offline output and manifest change. The initial
make verify failure on f9da05f51b concerned src/node115-agent-erase-state/nonce.rs.
After refresh to ef3b0818fe both make doctor and make verify passed.
