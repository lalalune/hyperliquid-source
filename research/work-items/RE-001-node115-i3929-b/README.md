# RE-001 #3929 — Rebuilding the Linux x86-64 #115 loader interface

Can one ordered import graph generate both symbol lookup and relocation
tables, including the dynamic handoff to constructors and finalization?
The Rust build reproduces 61,561 bytes across six entire sections and the
symbolic suffix of a seventh. See [offline.txt](offline.txt) for raw counts,
addresses, file offsets, SHA-256 digests and controls. No masks or patches.

Target SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial review at bf0aa906413e5f939677e90712503e713629347f, candidate
coverage check at fb70a31a1abb64d7b659372828a5ff54f225d06f.
The supplied lalalune #3929 acceptance criterion remains open. The progress
banner still shows 70/92. The audit's empty data registry is stale —
the catalogue includes .rodata and .data.rel.ro. The prior integrated ELF
audit documents a different release link. No issue service was queried.

## Reproduction from the repository root

Python 3.12.3, pyelftools 0.32, rustc 1.95.0 (59807616e), GNU binutils 2.42.
Only the independent MIT Rust table writer runs. The capture is read as data.

```sh
set -e
p=research/work-items/RE-001-node115-i3929-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > work/i3929-b-check.txt
cmp work/i3929-b-check.txt "$p/offline.txt"
```

Replay invokes `rustc +1.95.0 --edition=2021 "$p/link.rs" -o "$tmp/link"`
in a temporary build under work/, feeds semantic records on stdin and checks
the resulting sections, concatenation loader.bin and coordinator candidates.
The second serialization uses the same compiled writer. Optional read-only
registry check used for the candidate file follows.

```sh
PYTHONPATH=tools python3 -B - <<'PY'
import json,byte_progress
r=byte_progress.load_coverage('.','research/work-items/RE-001-node115-i3929-b/candidates.json',json.load(open('research/components.json'))['components'])
print([(s,v['raw_equal_bytes']) for s,v in r['data_sections']['node115'].items() if s not in ('.rodata','.data.rel.ro')])
PY
```

`make doctor` passed. Initial `make verify` failed on the existing
tools/elf_index.py digest. After main advanced to
38e8d57f39b82ebf12b82f223dddc714f4fbc3de it passed before submission.
No shared files changed in this packet.

## Observations and reconstruction

```sh
b=artifacts/node/115/hl-node
readelf -SW "$b"
readelf -dW "$b"
readelf -rW "$b" | grep -E '64df458 |64df460 |64ee170 '
objdump -d --start-address=0x1419300 --stop-address=0x1419326 "$b"
grep -E '^0x(1419300|5d48430)\b' work/index/node-115-fde.tsv
```

The seed list is empty. The entry FDE ends at 0x1419326. Its call at
0x141931f reads 0x64df458, the GLOB_DAT for __libc_start_main. The next
slot supplies __gmon_start__ to .init. The first PLT slot at 0x64ee170
binds __cxa_finalize. The sole export at 0x5d48430 spans seven bytes by FDE.
The 33 dynamic tags include the 168-entry init array, single fini entry,
scalar hooks and immediate binding policy.

[Provider evidence](../RE-002-node115-noble-import-bindings/bindings.json)
supplies ordered indices, types, providers and relocation uses for 498
versioned imports plus ten weak names in gap order. [Requirements](../RE-001-i11363-w46-elf-verneed-rebuild/requirements.json)
supplies provider and version spelling/order only. Replay pins both files.
Earlier loader-rela counted the records, gnu-hash parsed the export and
crt-plt-source-link rebuilt stubs and GOT.PLT. This build adds the following
joint reconstruction, excluding their ranges and the earlier verneed object.

* Assign version IDs from 2 on first use of each provider/version pair.
  Unversioned weak imports take 0 and the export takes 1. Provider IFUNCs
  become FUNC references. Nine observed weak function exceptions are explicit.
* Intern names in import order with the export inserted before import 284,
  then deduplicate library and version strings. Move the export to symbol
  509 for GNU lookup and derive its bloom bits and terminator chain hash.
* Group uses by symbol. Keep semantic locations and addends for the 1,189
  symbolic dynamic relocations. Discard PLT locations and derive all 278
  JUMP_SLOT destinations in symbol order after three reserved GOT.PLT words.
  Derive dynamic table pointers and counts from encoded lengths, alignment,
  requirement cardinalities and fixed link anchors.
* Changing the first symbol type, moving its GOT use, removing the first
  PLT use, shortening the constructor array or changing an import spelling
  produces the distinct mismatches recorded in the log.

These are sufficient layout rules inferred for this link. Import order,
use sites, weak binding choices, export placement, tag policy and section
anchors remain target-grounded inputs. This cannot establish original linker
provenance or recover the import graph from first-party source. The 59,534
relative relocations, actual callback bodies, loaded values, full ELF and
runtime compatibility remain outside this comparison. Candidate attribution
is foundation/native-libraries for coordinator review only. No gate change.
