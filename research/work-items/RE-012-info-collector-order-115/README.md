# RE-012 #3921 · Instruction order in L4 and zero-DEX collectors

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 2aea4c2465. Static ELF VAs, exclusive ends. Three unmatched
extents, two compiled bodies. No registration or gate change.

## Observations

| Collector | E8 callers | Raw equal | RELAs | Placed equal | FDE | LSDA |
|---|---|---:|---:|---:|---|---|
| 0x22ef4c0..0x22ef790 | 0x23dcda9, 0x23dcdc8 | 679/720 | 9 | 711/720 | 0x10efa64 | 0x20c204 |
| 0x22ef790..0x22efa60 | 0x23dc509, 0x23dc52b | 679/720 | 9 | 711/720 | 0x10efab8 | 0x20c240 |
| 0x2379b70..0x2379dbb | 0x2c6f4e5 | 508/587 | 18 | 580/587 | 0x10fec24 | 0x214038 |

The two side collectors use one compiled body. The displacement at +0x221
binds the renderer to 0x23db9b0 or 0x23dbe90 respectively, consistent with
[the order rows](../RE-012-info-order-slab-115/). After all nine placements
only the tree initialization at +0x49..+0x53 differs. The target copies
RAX to R8 before testing RAX and setting SIL. Rust places the copy after
both instructions. JE at +0x53 still reads ZF from TEST. A null root leaves
R8 zero and skips the load from +24. Otherwise the load replaces R8.

In the ring path the 136-byte step accounts for a key and a 128-byte
level. At +0x193 the level tag must be one. At +0x1cc a slot index equal
to the length at book +0x90 already stops traversal. A tag of two also
stops that chain before the renderer. The 272-byte slot contributes a
20-byte address from +248 to a 200-byte result. [levels.rs](levels.rs)
models the link at +16 as Option<usize> and the level key as i64. The
concrete types, meaning of skipped tags and behavior on cyclic links
remain unresolved. This is a projection for static compilation. The
renderer wrapper declares an external result and the tree step stays
out of line. Neither wrapper earns helper credit.

The [zero-DEX chain](../RE-012-info-dex-orders-115/) previously gave
600 bytes in the [shared reserve experiment](../RE-012-info-perp-collect-115/).
Keeping the same MIT Rust sources and changing spill placement yields
587. At +0xa5..+0xad the target saves RBX to stack +32 then tests RSI.
Rust tests first and saves second. JE uses the same flags on normal
completion. This argument assumes a writable stack and excludes faults
and asynchronous observation inside the sequence.

## Checks and limits

[verify.py](verify.py) checks complete symbol and FDE extents and
places only the four bytes of each PLT32 or GOTPCREL object field
using destination − 4 − field VA. No instruction bytes are masked
or reordered. [gaps.json](gaps.json) preserves both bodies, placements,
residual offsets and every source symbol. All 36 one-byte shifts of
destinations change the residual sets. Both local sequences decode
at instruction boundaries with no interior direct target from the same
body. The register check permits the independent MOV to cross its
neighbors and rejects swapping TEST with SETNE. The three 84-byte
FDEs and common CIE 0x103d604 match after reference placement. The
60, 60 and 68-byte exception tables match exactly. The allocator and error slots
resolve to 0x6355830 and 0x141e264. The row growth, cleanup panic and
personality slots resolve to 0x59623f0, 0x1680cab and 0x5cad7b0. The
remaining external bindings are memcpy through 0x64df508 and the resume
stub at 0x63f0a50 through 0x64ee178. No vtable closure,
indirect caller census, original flags or global link is inferred.

## Reproduce

Run at the repository root with locked offline dependencies and fresh
output directories. [offline.log](offline.log) records tool versions
and both object sets. The captured node and probes never run.

```sh
set -eu
p=research/work-items/RE-012-info-collector-order-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
make fde-index
for d in work/i94/C work/i94/D; do
    bash "$p/build.sh" "$d" work/i93/deps
    python3 -B "$p/verify.py" "$d"
done
```

Next isolate the live interval of the tree length in LLVM register
allocation. With fusion enabled the copy moves earlier but RDI and
R8 exchange roles. The same-sized result still differs.
