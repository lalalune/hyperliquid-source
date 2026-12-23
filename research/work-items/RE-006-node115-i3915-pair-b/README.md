# RE-006 · #3915 · Orderbook lifecycle unwind records

Do the 20 registered lifecycle bodies produce the same unwind metadata as
Linux x86-64 node #115? The target is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting HEAD and local paired main were `c6a201f3d929ab621c6d81e0a853e1f9382fce58`.
The shared checkout moved during analysis. The lifecycle packet, registry
shard, bulk ledger and comparison helpers were unchanged at
`544db51469ff99c198cfa09d95015104cc1e6d55`. Local paired main
`a59880b13335bdde013f4abb11d0855fd21ae224` also had those inputs.
No network or live PR query. The coordinator owns submission and central checks.

The local progress table lists 1,429 windows and 1,687,117 bytes for
`orderbook` (3/4 gates). The seed catalogue is empty. The
[bulk ledger](../RE-002-node115-unwind-comparison/open.tsv) lists the exact
20 [lifecycle](../RE-006-node115-orderbook-p03-lifecycle/) starts as
`not-built`, absent from its results. The older
[cancel by ID](../RE-006-i3915-cancel-id-link/) exception comparison covers
two different callers. This packet compares the 20 records directly, including
the six exception tables. No registry, code coverage or gate change.

## Reproduce

Run at the repository root on Linux x86-64 with the local Rust toolchain
and Python Capstone versions in [validation.log](validation.log).

```sh
set -eu
p=research/work-items/RE-006-node115-i3915-pair-b
sha256sum artifacts/node/115/hl-node
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py"
cmp work/i3915-pair-b/records.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier uses the existing MIT [book.rs](../RE-006-node115-orderbook-p03-lifecycle/book.rs)
and [census.build](../RE-006-node115-orderbook-p03-lifecycle/census.py) twice
in fresh directories under `work/i3915-pair-b` with one CPU, sequential jobs,
and no external crates or Cargo.lock. Both runs use rustc +1.95.0, edition
2021, opt-level 3, overflow checks and embedded bitcode enabled, warnings
allowed. The PIE rlib uses three codegen units. The ThinLTO driver uses
`-C save-temps --emit=obj,link -C link-arg=-Wl,--unresolved-symbols=ignore-all`.
Only the saved book object containing the selected functions is compared.
Neither link product nor capture runs. The object must repeat byte for byte
within the replay. Its logged whole-file hash can depend on build paths.

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.log) records the digest, compiler,
two builds, comparison totals and negative controls. The coordinator runs
`make doctor`, `make verify test catalogue-check`. No inventory or literal
analysis changes.

Proof of change: [records.json](records.json) retains both sides of each FDE
and CIE, common exception bytes including alignment, all decoded site rows,
dynamic relocation records, call witnesses and cleanup instructions.
Keys are original ELF VAs. Ends are exclusive. Object offsets are relative
to its `.eh_frame`. Site tuples give decimal start offset, length, landing
offset and action. Zero landing offset means no local pad.

Runtime logs: [validation.log](validation.log) is static comparison output.
The following six entries use the shared `zPLR` CIE at `0x103d604`.
The other 14 use `zR` at `0xca6ed8` and have no exception table on either side.

| Code start | FDE | Exception table | Call → cleanup examples |
|---|---|---|---|
| 0x58e0280 | 0x138970c | 0x3d68d4 | 0x58e0656 → 0x58e06c1 |
| 0x58e06e0 | 0x1389760 | 0x3d68ec | 0x58e0aac → 0x58e0b19 |
| 0x58e0b40 | 0x13897b4 | 0x3d6904 | 0x58e0f0c → 0x58e0f79 |
| 0x58e0fa0 | 0x1389808 | 0x3d691c | 0x58e1376 → 0x58e13e1 |
| 0x58e5b60 | 0x13899ac | 0x3d6bf4 | 0x58e6193 → 0x58e6236, 0x58e620b → 0x58e6234 |
| 0x58e6260 | 0x1389a00 | 0x3d6c10 | 0x58e6893 → 0x58e6936, 0x58e690b → 0x58e6934 |

### Observations

Each cancel instance has a single 23-byte protected interval ending at
the return PC of its recursive call. In both parent-link clearers,
`[978,1592)` maps four calls to offset 1750. The bounds call at +1707
in `[1694,1713)` maps to +1748, where `eb 00` jumps to +1750. The
other bounds call at +1728 has no pad. The verifier decodes from each
of the six entries and tests return PC minus one against the intervals.
The 14 call witnesses include a call through the memcmp slot in each
clearer. Inclusion in a range does not imply that a call can throw.

All six cleanup tails call through GOT `0x64df4a0` (RELATIVE to
`0x635de30`), then call PLT `0x63f0a50` (JUMP_SLOT `0x64ee178`,
`_Unwind_Resume`). The compiled CIE names `DW.ref.rust_eh_personality`
through PC32 and the slot names the routine through R_X86_64_64.
The node uses indirect PC-relative slot `0x64efa28` with RELATIVE
addend `0x5cad7b0`. The checker verifies the two helper FDEs and target
body hashes from catalogue entries `node115-native-w3-tls-0320`
(`_rjem_sdallocx`) and `node115-std-5cad7b0` (personality).

## Implementation and comparison

The [registry shard](../../byte-windows/fp-orderbook-p03.json) and original
packet anchor every complete STT_FUNC by size, hash, stored object bytes,
relocations and actual node FDE. The 20 bodies have 24,732/25,556 raw
equal bytes. All 20 require placement and zero remain unmatched. The 244
four-byte PC32, PLT32 and GOTPCREL fields use the prior packet's
`bindings.json` destinations plus each object addend minus field VA.
These are target-derived addresses. The code comparison is a binding
check and carries no new helper identity credit.

Of 20 FDEs, zero equal the unlinked bytes and all 20 equal after placement
(1,616 bytes). Of two shared CIEs, one is raw equal and both equal after
placement (56 bytes). The verifier uses `tools/unwind_compare_115.py` to
decode real records and independently checks the complete placed bytes.
At FDE +4 it computes field VA minus CIE VA. PC32 fields at +8 and,
where present, +17 use the code and table VAs minus field VA. CIE +19
uses the personality slot minus field VA. These placements assume the
observed layout. No residual mask or padding removal. All six exception
sections are raw equal, 138 payload bytes plus 14 zero alignment bytes.

An initial control exposed that placement overwrote a changed initial-PC
placeholder. The verifier now checks the original PC32 zeros. Eleven
in-memory controls reject changes to range, CFA, CIE, site length,
landing pad, alignment, three PC32 inputs, an LSDA relocation addend
and redirection to a byte-identical twin table. The last case changes
the expected placement, leaving the target immutable.

## Inference and limits

The release followed by resume fits cleanup of a copied vector of child
IDs in the reconstructed Rust. The metadata alone cannot establish
ownership, rollback or actual panic behavior. The allocator shim, search
and unlink placeholders, and target-guided layout remain assumptions.
No standalone linker reproduction, component identity or gate is claimed.
Next compare the unlink callees' compiled exception routes, starting
with `0x58e2a80` called from `0x58e0694` after the recursive interval.
