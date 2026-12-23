# RE-010 #3919 Funding collector exception metadata from Rust

Exchange, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Source and reference ea927a63b0d87f4d41228d4bfe76b8c02dd76fe3.

## Reproduce

From root with cargo 1.95.0 and locked dependencies cached

    p=research/work-items/RE-010-node115-exchange-funding/key-frames
    for i in a b; do
        w=work/frame3919-$i
        bash "$p/build.sh" "$w"
        bash "$p/run.sh" "$w" >"$w/result"
        cmp "$p/offline.log" "$w/result"
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: key-unwind traced linked cleanup pads. Rebuild
key-vector and key-collector with their pinned Rust probes and
placement checks. Join each verified raw body to its own ELF section
and zero-addend PC32 references from .rela.eh_frame. For identical
Vec bodies require the exact keys_a symbol from the call comparison.
Use that same specialization at both target placements. Require the
paired exception section suffix and DW.ref.rust_eh_personality symbol.
Check the shared CIE indirect slot 0x64efa28 resolves to 0x5cad7b0.

Runtime logs: offline.log records inputs, versions, object bytes,
relocations, placed bytes and target bytes. All coordinates are
linked ELF VAs except the object PC32 fields. Address fields use
destination minus field VA, except the backwards CIE distance at
FDE+4. The CIE starts at 0x103d604. No masks or captured execution.

| Code VA | Frame VA | LSDA VA | LSDA raw equal | FDE placed size / target |
|---|---|---|---:|---:|
| 0x22c06b0 | 0x10ebc48 | 0x2098e8 | 32/32 | 88/84 |
| 0x5b89b80 | 0x13c23a4 | 0x3f9268 | 20/20 | 84/84 |
| 0x5b6fa00 | 0x13bf384 | 0x3f78f4 | 20/20 | 84/84 |

Test results: two independent builds. All 72 exception table bytes
match directly. The placed CIE matches 32/32 once. Two placed frames
match exactly. Preserve the first extent mismatch. The compiler
emitted six DW_CFA_nop bytes after the final def_cfa_offset 304.
Separately packing to four-byte alignment and recomputing length
gives two padding bytes and matches all 84 target bytes. This is a
layout hypothesis. No compiler instructions removed. Per placement
detect three incorrect referents with unchanged CFI, plus flips at
two CIE, seven FDE and three LSDA offsets. Assignment base make verify
failed on the existing perp_trade_limits.rs digest and catalogue-check
reported stale research/catalogue/components.json.

## Remaining gaps

No code windows or gate requested. The matched data supplements
the three existing collector comparisons. Personality implementation,
actual linker layout policy and unwinder behavior remain open. Next
use the decoded frame rules to recover the sort caller registers.
