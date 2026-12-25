# RE-001 #3929 / Can both stderr writers and their two drops coexist?

Node runtime to foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7437a9d5b561b0bd822e3c3a51639c38c1de95c4. Uses the unchanged MIT
scope-write-all-5cf1a20/adapter.rs and scope-error-5cee460/error.rs
allocator probe with Rust std. Static comparison, no linked node.

## Reproduce

From repository root with work/ present, Python 3.12, pyelftools 0.33,
Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0 (LLVM 22.1.2).

~~~sh
d=research/work-items/RE-001-node115-entry-start/scope-joint-5cf1a20
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/joint.log && cmp work/joint.log "$d/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: prior offline log reproduced including the 157 and 64
synthetic sink cases. Only synthetic tests run. Each of three compiler
configurations built twice with identical object bytes within each pair.
Runtime logs: offline.txt records LLVM decisions, double-build hashes,
raw code and relocation fields. The prior log contains the readelf FDE
and catalogue checks and target disassembly revalidated here.
Proof of change: the same inlining cost of 320 ties the retry and value
drop decisions. Moving the threshold from 320 to 321 changes dispose
from 15 to 206 bytes while losing both writers (208 and 352 bytes).
The joint build uses threshold 225 and LLVM CGSCC replay of just the
successful drop_in_place into dispose remark from 321. Line tables
identify the site. The source directory maps to /adapter for stable
debug paths. No object code from the threshold probes enters this build.

## Implementation and comparison

| ELF VA range, end exclusive | Raw equal | Placed equal |
|---|---:|---:|
| 0x5cf3090..0x5cf3183 | 217 | 243/243 |
| 0x5cf17c0..0x5cf1934 | 348 | 372/372 |
| 0x5cee460..0x5cee531 | 194 | 209/209 |
| 0x5cf1a20..0x5cf1aee | 191 | 206/206 |

All 26 PC32, PLT32 and GOTPCREL fields use destination minus field
VA minus four. No masks. All four local PLT32 edges resolve to the
compared sections in this object. Each wrong helper substitution fails
individually. The two records, message and std path still match via
their object relocations and target RELATIVE slots. The four LSDA
windows match 72 bytes. Every compared byte has a bit-flip control.

## Results and limitations

950/1030 raw and 1030/1030 placed in one compiler configuration with
explicit inlining guidance. This establishes feasibility only. Original
flags, source identity, external helper implementations, dynamic error
payloads and whole-link layout remain open. These overlap existing
dependency comparisons. No registration or gate requested. Next compare
the four FDEs and their shared personality reference from this object.
