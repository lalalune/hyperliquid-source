# RE-009-node115-i11359-pair-b · Exchange map defaults on checkpoint read

**When omitted, `hip3_no_cross` and `dex_abstraction_enabled` become true and
`pmn` becomes zero.** An explicit false survives. This is a static finding
for two #115 MessagePack map visitors, conditional on all other fields succeeding.

- Component IDs `abci` / `storage`, issue #11359. Only this packet and ignored
  `work/i11359-pair-b/` are used. New code is MIT.
- Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial HEAD `e66749bc19166b3e5412517ffb857d91c98f686a`. The shared
  checkout advanced during analysis. Validated at
  `c4db87ea0eec8e557ab3191dcd55b63777366089`, compared locally with cached
  origin/main `b2b3c16216364e1ee9e94faa747090795201b5b4`. No hosting query,
  PR submission or registry edit. Open PR count unavailable offline.
- [Absent-field classifications](../RE-012-i11358-state-file-absent-fields/README.md)
  exclude default values. [Scalar reads](../RE-012-i11358-state-file-scalars/README.md)
  explicitly leave defaults 46, 50 and 55 and duplicate inputs open.
  `src/node115-abci/src/state/state_scalars.rs` leaves absence as `None`.
  [Direct leaves](../RE-009-node115-rmp-exchange-direct-leaves/README.md)
  cover explicit writer values. This packet binds the missing read semantics,
  checks the local visitor independently and follows its selected output into
  [compact slots](../RE-009-node115-complete-compact-roots/slots.tsv).

## Evidence

Change types: non-ui

Proof of change: [records.tsv](records.tsv) gives original ELF VAs, offsets,
bytes, decoded operands, signed table cells, relocation and diagnostic data.
[frames.tsv](frames.tsv) gives 14 complete unwind extents with exclusive
ends and raw hashes. The verifier reads the header pairs and PC-relative FDEs
from the ELF, checks their CIE encoding and decodes each extent to its end.
These are unwind bounds. No complete CFG or source ownership is asserted.

### Observations

The local call chain includes `0x26a38aa → 0x1b44f30`, `0x1b45512 → 0x199ce60`
and the fixmap call `0x199cfcc → 0x1850600`. The second reader is reached at
`0x32cb0dc → 0x2fd7260`. For fresh positive fixint keys both use slot
`0x64e27b0 → 0x347f020`. Below 59 the tag-9 result carries the key unchanged.
Signed cells at `0x4ac778` and `0x655820` select the arms. Each duplicate
branch independently supplies the literal name and length to the duplicate
template at `0x43351a` before fetching a second value.

| Key | Field | Local arm | Second arm | Decoded + | Compact + | Missing |
|---|---|---|---|---|---|---|
| 23 | spot_disabled | 0x1852748 | 0x2fd93e7 | 0x278c | 0x42ac | error |
| 38 | evm_enabled | 0x1852851 | 0x2fd94f0 | 0x278d | 0x42ad | error |
| 46 | hip3_no_cross | 0x1852a50 | 0x2fd96f2 | 0x278e | 0x42ae | 1 |
| 50 | dex_abstraction_enabled | 0x1850e02 | 0x2fd7a72 | 0x278f | 0x42af | 1 |
| 55 | pmn | 0x185297d | 0x2fd961c | 0x2750 | 0x4270 | 0 |

- Both visitors initialize four flag bytes to 2. Value slot
  `0x64e2590 → 0x3482410` routes C2/C3 to 0/1, written only after tag 9.
  At `0x185b940/0x185c799` and `0x2fe2947/0x2fe3819`, 2 on keys 23/38
  enters the missing-field path (`0x4325c4`). The two formatter helpers
  `0x18be120/0x3046740` store tag 6 on normal return.
- At `0x185cea0/0x185cfab` and `0x2fe3f40/0x2fe404a`, AND selects bit 0,
  CMP tests the original byte against 2, MOV sets 1 and CMOVNE substitutes
  the bit only when present. Stores end at `0x185de15/0x2fe4efb`.
- Key 55 uses `0x64dfeb0 → 0x14b7aa0`. CF uses an eight-byte check then
  BSWAP at `0x14b7cff`. Success sets a separate presence word. On exhaustion
  `0x1853c2b..0x1853c38` selects zero in R12 when bit 0 of stack+0x58 is
  clear. The second path `0x2fda847..0x2fda857` uses R13 and stack+0x90.
  Selected saves at `0x1853d48/0x2fdac85` feed `0x185dd88/0x2fe4e6e`.
  The verifier checks forward paths between selected definitions and uses,
  including jumps over error-only scratch reuse at `0x185d2be/0x2fe4389`.
- Local success copies the +0x28 suffix (0x2780 bytes) at `0x199d126`,
  then the 0x27a8 aggregate at `0x199d69c`, `0x199d760` and `0x1b4511a`.
  Following the [startup handoff](../RE-017-node115-local-hardfork-materialization/README.md),
  `0x2cc19ea → 0x3c13610` calls through `0x64e9630 → 0x3c2e860`.
  `0x3c2ebca → 0x3c2f251` carries four bytes through stack+0x110.
  `0x3c2ebdb → 0x3c2f2aa` copies 16 bytes from +0x2748 through stack+0x130
  to +0x4268. The upper qword lands at +0x4270. `0x3c13689` copies 0x42c8 bytes.

### Inferences and boundaries

Field semantics follow the key, diagnostics, selected successful stores and
compact offset join. Assume normal helper returns, ABI-preserved registers,
ordinary memcpy, valid buffers, no aliasing writes and the successful local
handoff. The forward walk checks direct writes to specified operands on one
structural route. It does not establish feasibility of every intervening
branch, indirect writes, all cleanup paths or all callers. Only the local
path is followed to materialization. No array, string-key or cached-marker
claim is made here.

## Implementation and comparison

Test results: Two standalone builds of [probe.rs](probe.rs) independently
matched the selected-path model on 323/323 projections each. [cases.tsv](cases.tsv)
records input, consumed bytes and result. Output concatenates the four flag
bytes and little-endian qword for inspection. The 288 positive cases vary
required booleans, both three-way flag states, omitted/zero/asymmetric/max
qword, order and suffix. The 35 negatives cover 15 duplicates including
absent or invalid second values, five missing markers, five reserved C1,
all eight CF truncations and two missing required fields. Six independent
in-memory instruction mutations failed the corresponding operand checks.

Runtime logs: [validation.log](validation.log) records commands, versions,
registry lookup, hashes, comparisons and mutation results. No target execution.
The expected cases are a static branch model with decoded flag immediates.
The Rust probe handles only projected positive fixint keys, C2/C3 and CF
values and selected errors. Unrelated fields are assumed satisfied. These
small maps alone cannot pass the full Exchange reader.

## Reproduce

From repository root on Linux x86-64 with Python 3.14.10, Capstone 5.0.7,
GNU binutils 2.47 and rustc 1.95.0. No Cargo graph or external Rust crates.
The default verifier compares all retained records. Initial generation used
`--write` after compilation.

```sh
set -eu
P=research/work-items/RE-009-node115-i11359-pair-b
W=work/i11359-pair-b
mkdir -p "$W"
export TMPDIR="$PWD/$W" CARGO_BUILD_JOBS=1
sha256sum artifacts/node/115/hl-node research/work-items/RE-009-node115-complete-compact-roots/slots.tsv
for run in first second; do
    rustc --edition=2024 -C codegen-units=1 "$P/probe.rs" -o "$W/probe"
    python3 -B "$P/verify.py" > "$W/$run.log"
done
cmp "$W/first.log" "$W/second.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The separate registry check streams adjacent start/end pairs. Exact ranges
are context only. Absence says nothing about partial overlaps or prior research.

```sh
python3 -B - <<'PY'
import csv,re
p="research/work-items/RE-009-node115-i11359-pair-b"
with open(p+"/frames.tsv") as f:
    frames={int(r["start"],16):int(r["end"],16) for r in csv.DictReader(f,delimiter="\t")}
hits=set()
with open("research/catalogue/byte-coverage.json","rb") as f:
    tail=b""
    while chunk:=f.read(262144):
        buf=tail+chunk
        for a,b in re.findall(rb'"start":(\d+),"end":(\d+),',buf):
            if frames.get(int(a))==int(b): hits.add(int(a))
        tail=buf[-80:]
for a in frames: print(hex(a),"exact range found" if a in hits else "no exact range")
PY
```

## Results and limitations

This resolves three map defaults plus five duplicate guards in each of two
readers. No compiled body comparison, masking, Rust integration, registry
credit or gate change. Repository-wide checks belong to the coordinator.
Real checkpoints, subsequent blocks, historical voters and later roots remain
unverified. Next trace the same fields on the sequence path and check which
defaults can survive the later required-field checks.
