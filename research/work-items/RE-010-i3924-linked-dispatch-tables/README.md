# RE-010 #3924 · Linking the nested selector and venue tables

Component action-dispatch. Static Linux x86-64 node #115 comparison at ELF
virtual addresses. The input is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 8601f56194. No captured code or linked probe is executed.

## Question and scope

Does a real linker reproduce the five outstanding tables from the
[27-table snapshot](../RE-002-node115-action-dispatch-data-closure/jump-tables.tsv)
at e09558b1c2, including the second copy in each adjacent pair? The
[selector](../RE-010-node115-recording-key-pair/) and
[venue](../RE-010-node115-venue-name-handlers/) packets already checked
arm offsets during their builds. Their reader windows remain registered
once. This experiment retains the linked bytes, tests layout across
functions, and checks all 14 references from the readers to these tables
and the venue strings without masking any data displacement.

## Observations

| Caller site | Reader FDE, exclusive end | Table | Cells | LLD reader raw equal |
| --- | --- | --- | ---: | ---: |
| 0x2bdbc52 | 0x2668210..0x26683e2 | 0x5f270c | 4 | 426/466 |
| 0x551d10f | 0x4e0fd10..0x4e10079 | 0x915b34 | 92 | 761/873 |
| 0x5536d3f | 0x4e10080..0x4e103e9 | 0x915ca4 | 92 | 757/873 |
| 0x55f9b4e | 0x59f6fa0..0x59f7172 | 0x9386b8 | 4 | 426/466 |
| 0x55fac1e | 0x59f7180..0x59f7352 | 0x9386c8 | 4 | 426/466 |

* Both linkers reproduce 784/784 table bytes. Each PC32 cell at P
  contains S + A - P from the emitted relocation. Adding each signed word
  to its own table base lands on a decoded instruction in the corresponding
  reader, including all 36 distinct destinations per selector. The 92-cell
  selector pair reuses one compiler body. The venue functions have three
  symbols. The 196 offsets and both images are in [records.json](records.json).
* Three messages of lengths 50, 36 and 45 are contiguous in compiler order
  at 0x5f3d49 and 0x93a17d. Both upper handlers share the latter block.
  The length, lowercase and canonical-name references use offsets 0, 86
  and 50. All 262 physical bytes agree. The same 131-byte source is used
  twice.
* The 24-byte exception sections at 0x22a400, 0x3e2c54 and 0x3e2c6c
  agree including alignment, 72/72. Each has 21 parsed LSDA bytes. For all
  five readers the object and node agree under tools/unwind_compare_115.py
  on the range, CIE, CFA, personality and parsed exception data after
  resolving pointers. The selectors have no LSDA. The venue readers use
  rust_eh_personality. FDE addresses and LSDA ownership are recorded.
* LLD emits the observed seven 0xcc bytes after the first selector and
  fourteen after the first upper handler. GNU ld emits NOPs in both gaps.
  This distinguishes linker layouts without identifying the original
  linker. These 21 bytes are outside the FDEs.
* The linked text agrees at 2,796/3,144 bytes raw and 2,792/2,792 outside
  88 four-byte call fields. All five remain relocation-qualified, zero
  raw-identical. These are alternative comparisons of existing windows.
  The original unplaced comparisons have 2,811 raw-equal bytes. The
  different raw counts include incidental equal bytes in call operands.

## Reproduce

Use the repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (59807616e), its bundled LLD 22.1.2 and
GNU binutils 2.42. The driver builds twice in separate ignored directories.
It reuses the MIT Rust inputs and flags from the two packets above.
The key receiver change is checked against their source hashes and every
unplaced reader against the original compiler output. GNU objcopy prefixes
the two selector objects' symbols to avoid duplicate definitions.

```sh
p=research/work-items/RE-010-i3924-linked-dispatch-tables
python3 -B research/work-items/RE-010-node115-recording-key-pair/census.py
python3 -B research/work-items/RE-010-node115-venue-name-handlers/verify.py
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The driver passes -e 0 --gc-sections --emit-relocs --no-relax
--unresolved-symbols=ignore-all and the corresponding linker script.
[central.ld](central.ld) and [upper.ld](upper.ld) give the first VA of
each output group. No second reader, second table, second LSDA, arm
address, internal string position or padding byte is supplied. The
linker places the rest using input section order and alignment.
Shifting only the table bases by four in a third link increases each
reader LEA displacement by four and decreases every table word by four.
Each build rejects a one-bit change at every one of 3,144 reader and
1,139 data, exception and padding byte positions. See [offline.log](offline.log).

## Limits

Placement is conditional on the supplied VAs. The linked probes leave
external calls unresolved and put other helper code at an arbitrary base.
The checker validates the node's 58 selector and 30 venue call operands
against the prior packets separately. It does not establish linked helper
placement, GOT or PLT identity, vtable closure, original build graph or
behavior. The scripts discard .eh_frame and the frame comparison uses
the original compiler objects. No new text registration or gate change.
The older 22 table comparisons remain separate. The 27-table snapshot
is not a full component inventory. Next check the nested selectors'
callee placements independently of their observed call operands.
