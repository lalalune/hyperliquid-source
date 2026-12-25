# RE-010 #3919 Funding collector frame extent under two linkers

Exchange, MIT, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and reference revision 24de5d09a577f996972850aca952561b2590a1e1.

## Reproduce

From root with cached dependencies and fresh directories

    p=research/work-items/RE-010-node115-exchange-funding/key-linker
    for i in a b; do
        bash "$p/run.sh" "work/collector-link-$i" > "work/link-$i.log"
        cmp "$p/offline.log" "work/link-$i.log"
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: key-frames had an 88-byte compiler record and a
manual four-byte packing hypothesis. Rebuild the key-collector
probe with its locked offline release profile and saved Rust objects.
Link the collector object directly through GNU ld 2.42 and rust-lld
22.1.2 with the same script and section garbage collection. Keep
.eh_frame explicitly. Use the verified collector call map as absolute
symbol definitions, following RELATIVE slots for indirect calls.
These are target-informed placements. No binary input to either
linker except Rust build output. Never run the resulting files.

Runtime logs: offline.log records Rust 1.95.0, tool identities,
inputs, raw target and linked bytes, differences and control results.
Addresses are ELF VAs. The input at 0x22c06b0 ends at 0x22c08e8.
Compare every byte and independently resolve the six direct fields
and four indirect fields through each linker's own GOT.

| Field | GNU ld | LLD |
|---|---|---|
| Code raw equal | 563/568 | 563/568 |
| Resolved calls | 10/10 | 10/10 |
| Exception table at 0x2098e8 | 32/32 | 32/32 |
| Personality CIE | 29/32 | 29/32 |
| FDE start | 0x10ebc48 | 0x10ebc60 |
| FDE raw equal | 81/84 | 88 vs 84 extent mismatch |

Test results: identical logs in two builds. GNU ld produces the
target extent directly. Only the backwards CIE distance differs
at FDE+4. The local CIE replaces the shared one at 0x103d604.
Both CIE references at +19 resolve to 0x64efa28 containing the
personality value 0x5cad7b0 after relocation. LLD retains another
24-byte CIE before this pair and four additional trailing zeros in
the frame. No repacking or masks. All text differences lie in the
four GOTPCREL fields, with different slot orders. Relink each case
with malloc shifted eight bytes and observe identical code but
changed GOT. Moving only the LSDA by four bytes preserves its content
and changes the frame pointer field at +17. Assignment base
catalogue-check reported stale research/catalogue/byte-coverage.json.

## Limits

This demonstrates one linker that produces the observed padding.
It cannot identify the original linker. Callee implementations,
shared CIE placement, global GOT ordering and full ELF identity
remain open. No new window or gate. Next compare the drift callee
frame with the same linkers and check its shared CIE relationship.
