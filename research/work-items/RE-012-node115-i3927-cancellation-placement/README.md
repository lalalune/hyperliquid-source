# RE-012 #3927 · Placing four node connection cleanup bodies

Linux x86-64 node #115, component `node-runtime`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static replay against `artifacts/node/115/hl-node`. New work MIT.

## Evidence

The [async cancellation build](../RE-012-node115-i3927-pair-a/records.json)
and [connection task build](../RE-001-node115-connection-task-drops/records.json)
emit identical unlinked code for each of four full FDEs. The compiler symbols
differ. All 17 relocation offsets, kinds, addends and destinations agree.
The two 97-byte copies of the large layout use different job and timing helpers.
The six incoming calls and independent helper calls in the
[parent functions](../RE-012-node115-i3927-pair-a/README.md) select those bindings.

| ELF virtual address range, exclusive end | Offset in placed.bin | Raw equal | Outside PLT32 | Placed equal |
|---|---:|---:|---:|---:|
| 0x2aac810..0x2aac871 | 0 | 81/97 | 81/81 | 97/97 |
| 0x2aace80..0x2aacee1 | 97 | 81/97 | 81/81 | 97/97 |
| 0x2aace10..0x2aace71 | 194 | 81/97 | 81/81 | 97/97 |
| 0x2a9fee0..0x2a9ff5a | 291 | 109/122 | 102/102 | 122/122 |

Each signed little-endian PLT32 field receives destination − 4 − field VA.
[verify.py](verify.py) derives [placed.bin](placed.bin) from the compiler
bytes and recorded bindings before checking the linked code at VA − 0x1000.
All 413 bytes match with zero masks. Four 16-byte exception tables match
separately. The four unlinked bodies qualify outside 68 relocation bytes.

The [accepted stream model](../RE-012-node115-small-bodies-03/records.json)
already occupies the last interval as `node115-small-body-2a9fee0`.
Its 122 bytes at offset 362, five PLT32 bindings and LSDA also agree.
Keeping the original row as `prior_candidate` gives one comparison for
that span and adds 13 raw-equal bytes. Only the first three windows add
extent, 291 bytes. The async packet's `--base` check refers to its historical
snapshot `e66749bc19166b3e5412517ffb857d91c98f686a`, before this registration.

## Reproduce

From the repository root, use Python 3.14, Capstone 5.0.7, rustc 1.95.0
and GNU binutils 2.47 for the two original checks and the placement replay.

```sh
p=research/work-items/RE-012-node115-i3927-cancellation-placement
python3 -B -O research/work-items/RE-012-node115-i3927-pair-a/verify.py
python3 -B research/work-items/RE-012-node115-small-bodies-03/verify.py --controls
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

- Change types: non-ui
- Test results: 17 shifted destinations, 17 omissions and three corrupted prior inputs rejected.
- Proof of change: [placed compiler code](placed.bin) agrees at all four complete extents.
- Runtime logs: [offline checks](validation.log). No target execution.

These bindings test local placement. The original field types, helper
implementations, runtime behavior and whole-node link remain open.
