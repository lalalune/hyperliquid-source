# RE-002 #11363 Which format objects does core select on invalid string slices?

Foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d90100152cdc545e228fd35e9f4bcea600b9054a.

## Evidence

Change types: non-ui
Proof of change: The two registered text matches previously left six associated read-only ranges and five GOT/RELATIVE pairs outside the catalogue. Rebuilding the core CGU connects the 10-byte stub at ELF VA 0x16806c0 via 0x64e1f00 to the 1184-byte handler at 0x16806d0. Two internal calls via 0x64df670 lead back to the stub. Other linked slots resolve to option unwrap failure, unsigned Display and character Debug. The shared panic_fmt relocation is verified again and excluded from new credit.
Test results: Two builds agree. Both trial FDEs differ. All 1194 bytes agree after placement with no masked bytes. Six trial GOT locations fail the relocation comparison. All 32 first/last byte mutations differ.
Runtime logs: records.json contains compiler disassembly and relocations, string symbol offsets and sizes, trial and placed bodies, input hashes, relocated fields and proposed windows. Offsets address decoded linked.hex.

| Displacement VA | Object VA | Bytes | Interpretation from compiler data |
|---|---|---:|---|
| 0x1680759 | 0x46e98d | 5 | Truncation marker |
| 0x16807f0 | 0x44ab3c | 45 | End out of bounds |
| 0x1680a45 | 0x44b92a | 79 | End inside a character |
| 0x1680ac1 | 0x44009e | 81 | Start inside a character |
| 0x1680b0a | 0x441088 | 47 | Start out of bounds |
| 0x1680b5f | 0x44f39f | 42 | Begin exceeds end |

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3, binutils 2.42, rustc 1.95.0 and bundled rust-lld 22.1.2. Reuse chrono-writer-relocations/glue.rs, compile_object and the same release dependencies with their existing licenses. Static comparison only.

```sh
make fde-index
e=research/work-items/RE-002-node115-data-objects/slice-error-formats
python3 "$e/replay.py" work/target/assets-fees-book-jem/release/deps >work/slice-formats.json
cmp work/slice-formats.json "$e/records.json"
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The core compiler object's PC32 references identify five local symbols in .rodata.str1.1 and one separate marker section. The unmerged trial pool supplies bytes by symbol extent, including format controls and terminators. Each string gets a separate pool origin to model final string merging. For GOTPCREL, a trial link locates the compiler symbol's relative slot. Relinking shifts the GOT origin to place that slot. Replay assembles all 29 four-byte fields from the relevant linker outputs, checking each effective address. Direct local code references use the original trial placement. No target bytes supply fields.

## Results and limitations

Propose 16 raw-equal windows totalling 459 bytes, comprising 299 in .rodata, 40 in .got and 120 in .rela.dyn. Placement depends on observed addresses. This does not reproduce global linker ordering, establish runtime branch reachability or request a full gate. Next follow the option unwrap failure call at 0x1680955 to its own message and panic dispatch.
