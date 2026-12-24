# RE-002 · #11363 · Node #115 ELF layout and file coverage

Foundation, build provenance, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `235301406f18926c24928a38a6b54c74c360257e`.
The comparison includes the two restored data shards described below.
New material is MIT. No captured code executed. No component gate requested.

## Question and results

Can a section layout predict every ELF header, initial PLT pointer and byte
between sections, and where does the current comparison registry still lack
a source object? The [Rust model](layout.rs) yields **5,726 raw-equal bytes**
in 17 disjoint file ranges. Two builds produced the same payload. This is a
conditional layout reconstruction. The original section sequence, sizes,
alignments, flags, loader policy, symbol counts and Linux ABI are observations.
The writer has no target file input and no table of addresses or offsets.

[File ranges](ranges.tsv.xz) cover the 105,896,032-byte file exactly once.
The scope of #11363 is **10,389,532 bytes**, after removing 83,719,936 bytes
of `.text` and 11,786,564 bytes in `.gcc_except_table`, `.eh_frame_hdr` and
`.eh_frame` owned by #11364. The generated progress denominator of
22,176,096 bytes includes those unwind sections. SHT_NOBITS has no file bytes.
The [summary](summary.json) separates each class and section.

| Baseline status | File bytes | Meaning |
| --- | ---: | --- |
| published | 7,249,779 | Same extent and window ID in the baseline catalogue and registry |
| pending | 800 | Additional disjoint raw-equal windows absent from the catalogue |
| restored | 9,072 | Same published extents, alternate already-pinned comparisons reinstated |
| layout-model | 5,726 | Rebuilt here, including file headers and nine alignment gaps |
| prior-CRT | 4,504 | `.init`, `.fini`, `.plt` under the prior complete CRT-tail hash |
| prior-w46 | 960 | Prior Rust `.gnu.version_r` ELF payload, rechecked raw |
| prior-normalized | 334,907 | Outside registry, within normalized compiled ranges of the data-objects study |
| unpaired-object | 1,294,067 | Outside both registry and that normalized set, by object VA, kind and earlier owner leads |
| unlinked-relative | 1,424,616 | 59,359 complete RELATIVE records lacking registered final slot/addend placement |
| loader-slot | 62,024 | Zero file words in GOT or init/fini arrays. RELA side effects are separate |
| TLS-separate | 2,848 | Absent in baseline. See companion #11363 B for its full `.tdata` comparison |
| compiler-stamps | 209 | Four observed `.comment` stamps, combined toolchain output still unlinked |
| link-digest | 20 | GNU build ID descriptor needs the final integrated link |

The TSV uses hexadecimal physical file offsets, decimal byte lengths, section or
header name, status and specific ID or reason. The object field begins with the
original ELF VA in hex. Counts for pending and published are exclusive.
`prior-normalized` uses the [data-objects](../RE-002-node115-data-objects/README.md)
zeroed pointer and relative jump-cell form. Its 33,002 ranges are a separate
measurement and are never added to the registry as raw matches. Ownership labels
are historical leads. No claim is made that every unpaired byte differs.

## Registry discrepancy and restoration

At 235301406f, the generated data catalogue has 33,149 rows and 7,258,851
compared bytes. The live registry has no overlaps but only 32,796 rows and
7,250,579 bytes. Comparing section, address, length and digest reveals 25
pending objects totalling 800 bytes plus 378 missing objects totalling 9,072.
Commit f188e18675 withdrew one side of duplicated data windows, then
3413074d9c withdrew the other side for 377 alloc panic locations and the
hashbrown location at VA 0x641cc98. The latter commit explicitly expected
the rust-alloc and evm-rpc representatives to remain.

The [restored rows](restored.tsv) map VA, length, published ID and proposed
ID. Only the two listed shards below are restored from f07bae8005. This
retains every current row. The 378 objects use their already-pinned source
files and relocation records at 235301406f. Every published extent has exactly
one representative after the restoration. These rows restore measurements
previously published under different IDs and add no new compiled objects.

The [data-only comparison](data-check.log) uses `byte_progress.compare_data`
with dynamic relocations restricted to slots intersecting each window.
33,174 comparisons pass, covering 7,259,651 raw-equal bytes including
170,304 dynamic relocation bytes. Data pointer slots must agree as raw
zero words. No pointed-to object is credited automatically.

The provisional [object partition](../RE-002-node115-data-objects/objects.tsv.xz)
intersected with that union yields 5,176/8,475 fully covered panic locations
(124,224 bytes), 8,490/12,581 fully covered Rust vtables (275,576 total covered
bytes, including any partial objects), and 15,074/19,974 fully covered jump
tables (3,890,484 covered bytes). No C++ type-info or vtable bytes are registered
in that partition. These deductions use object boundaries, independent of the
older normalized comparator. The 63,240 C++ bytes, incomplete method identity,
other unmatched data and final link remain open.

Later main covers all 378 of these extents again. It re-registered 225 of the
alloc locations in the same shard, and the other 153 rows are held by the
i11363 data-object, l1-shared location and compiled-object shards. Neither
shard above is therefore restored on landing. A second copy would overlap.
The discrepancy is a record of the state at 235301406f. Only the four
complete sections of [candidate.json](candidate.json) are registered from
this packet.

## Implementation and evidence

The PIE writer places each file-backed section at the next aligned offset.
Each change to the next of four load segments adds a page of VA bias.
The TLS zero-fill overlaps later file positions without consuming file bytes.
RELRO rounds the memory end to the next page. The final BSS alignment changes
its VA while the file position remains the end of `.data`. The writer derives
entry, segment sizes, section-name offsets, section directory offset and all
addresses. Its three header regions are 64, 672 and 2,112 bytes, the section
name pool is 323 bytes, and the nine alignment gaps total 231 bytes.
The 16-byte GNU build-ID note prefix excludes the 20-byte descriptor.

At VA 0x63f0a40 the first indirect jump occupies six bytes and reads the slot
at 0x64ee170. Its next instruction at 0x63f0a46 pushes relocation index 0.
The model derives the first GOT.PLT word from `.dynamic`, leaves two reserved
words zero, and generates all 278 subsequent pointers at stub+6. The replay
checks the corresponding JMP displacement, PUSH index, resolver branch and
JUMP_SLOT address/type/symbol bounds/addend for all stubs. Initial file words
are compared raw. The loader's eventual writes from `.rela.plt` are outside
the registry's `.rela.dyn` masks. This result agrees with the
[prior LLD comparison](../RE-002-node115-crt-plt-source-link/comparison.json).
The earlier CRT tail overlaps the model only in padding, which the ledger
counts once.

[Proof](proof.json) records offsets and hashes, and six negative controls.
Swapping `.rodata` with the exception table changes 23 name bytes. Changing
text alignment or charging TLS zero-fill to the file changes header placement.
Using stub+5 differs in 278 GOT.PLT positions. Flipping a byte in the first
or last import slot fails at index 0 or 277. No normalization is applied.

[Four proposed complete data windows](candidate.json) cover 3,268 bytes,
including the interpreter, GNU ABI note, GOT.PLT and
[prior Rust verneed object](../RE-001-i11363-w46-elf-verneed-rebuild/README.md).
These intersect the model or prior proofs. They are not additional to the
ledger's totals. Headers, padding, partial notes and unallocated name strings
stay outside this proposal. Foundation/native-libraries is a registry
allocation for linker and ABI data.

## Reproduce

From the repository root, Python 3.12.14, rustc 1.95.0 (59807616e, LLVM
22.1.2, aarch64-apple-darwin host), GNU binutils 2.47.20260726. Only the
independent metadata writer runs, compiled twice with `--edition=2021 -C
opt-level=2`. No crates, target instructions, linker invocation or service
are needed for that writer. The node is a read-only mapping. The two
executables' output streams are compared. See [offline.log](offline.log).

```sh
set -e
p=research/work-items/RE-002-i11363-pair23-A-layout
mkdir -p work
readelf -hWlS artifacts/node/115/hl-node
objdump -d --start-address=0x63f0a30 --stop-address=0x63f0a60 artifacts/node/115/hl-node
python3 -B "$p/replay.py"
python3 -B research/work-items/RE-002-node115-data-objects/verify.py --quick
base=$(mktemp -d work/i11363-base.XXXXXX)
git archive 235301406f18926c24928a38a6b54c74c360257e research/data-windows.json research/data-windows research/catalogue/data-coverage.json | tar -xf - -C "$base"
python3 - "$base" <<'SNAPSHOT'
from pathlib import Path
import json, subprocess, sys
root = Path(sys.argv[1])
for name in json.loads((root/'research/data-windows.json').read_bytes())['shards']:
    path = root/name
    if not path.exists():
        path.parent.mkdir(exist_ok=True,parents=True)
        path.write_bytes(subprocess.check_output(['git','show','235301406f:'+name]))
SNAPSHOT
git archive f07bae8005 research/data-windows/dep-rust-alloc-src-locations.json research/data-windows/dep-evm-rpc-harness-data.json | tar -xf - -C "$base"
python3 -B "$p/ledger.py" --base "$base"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The option `--base` pins the historical registry, restored shards and
generated catalogue independently of later integrations.
Run the following in a checkout with just the restoration applied
to independently reproduce the data-only counts with the complete loader. The optional four candidates and any
concurrent registrations change the totals.

```sh
PYTHONPATH=tools python3 -B - <<'PY'
import byte_progress, json
r = byte_progress.load_coverage('.', 'research/data-windows.json', json.load(open('research/components.json'))['components'])
print(json.dumps(r['data_totals'], indent=2))
print(json.dumps(r['data_sections'], indent=2))
PY
```

No final catalogue regeneration, full integrated link or runtime acceptance
is asserted by this packet. Next determine which of the unregistered
RELATIVE placements can be generated from rebuilt object relocations without
using the captured addends as input.
