# RE-002 #11389 · Row88 collector and tree call frame records

Foundation, Rust alloc and core. Linux x86-64 #115 ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d0772db28354deecc8deb39b83fc5e7e43953448.

## Evidence

Earlier packets matched code and exception tables but left CFI open.
Two runs compare these entire .eh_frame records and regenerate the
corresponding eight-byte .eh_frame_hdr pairs from the indexed layout.

| Code VA | FDE VA | Object bytes | Placed equal bytes | Header pair VA |
| --- | --- | ---: | ---: | --- |
| 0x2eea5d0 | 0x11bcc58 | 72 | 72 | 0xbf3054 |
| 0x2ee7920 | 0x11bc70c | 60 | 60 | 0xbf2f44 |
| 0x2ee76e0 | 0x11bc668 | 60 | 60 | 0xbf2f24 |
| 0x2ee8820 | 0x11bc924 | 84 | 84 | 0xbf2fcc |
| 0x2ecf610 | 0xda1a30 | 76 | 76 | 0xbf29bc |
| 0x2ee7f30 | 0xda3660 | 56 | 56 | 0xbf2f74 |
| 0x2f0a890 | 0x11bf44c | 84 | 80 | 0xbf378c |

## Implementation and comparison

Use the object's section symbol index to distinguish same-named
navigation sections, then follow the PC32 relocation back to FDE+8.
Check range length and the backward CIE pointer. Place the CIE distance,
function delta and where present the LSDA delta at +17. Verify the
object table against the target at that address. The shared zR CIE
at 0xca6ed8 matches raw (24 bytes). The zPLR CIE at 0x103d604 matches
all 32 after binding DW.ref.rust_eh_personality to 0x64efa28, a
RELATIVE slot for 0x5cad7b0. The slot association uses target layout.
Header pairs encode both addresses relative to 0xb9ea40.

The final iterator FDE fails strict extent equality. After the
advance by one and CFA offset 64 (41 0e 40), the standalone object
ends with four DW_CFA_nop bytes. Remove only that full terminal word
and recalculate record length. Preserve the original in offline.log.
No masks. Each individual field omission and each one-bit mutation
per output byte fails. Header checks validate encoding against the
index derived from the same ELF, not independent address discovery.

## Reproduce

From root with make fde-index and the two fresh takepair builds per
../take-88-collector/README.md (locked offline jemallocator 0.6.0,
three CGUs, release ThinLTO). Python 3.12, binutils 2.42, Capstone
5.0.7 and rustc 1.95.0. Only compiler outputs and ELF data are read.

    d=research/work-items/RE-002-node115-i11389-a
    python3 "$d/take-88-slice/replay.py" | diff -u "$d/take-88-slice/offline.log" -
    python3 "$d/take-88-iterator/compare.py" | diff -u "$d/take-88-iterator/offline.log" -
    python3 "$d/take-88-frames/frames.py" | diff -u "$d/take-88-frames/offline.log" -
    (cd "$d/take-88-frames" && sha256sum -c MANIFEST.sha256)

## Controller handoff

Review six placement-only FDEs (408 bytes) and the separate 80-byte
repacked case. Check overlap before considering shared CIEs or headers.
No code length or gate requested. The two builds model compatible layouts.
Personality implementation and joint collector/slice identity remain open.
Next test VecDeque in the three-unit collector build.
