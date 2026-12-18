# RE-012 #3927 | Conditional hash jobs at 0x5660430 and 0x566b2d0

Node-runtime dependency evidence, Linux x86-64 hl-node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 50268e8fab plus the worker and job readers in this submission.
Static analysis only. Which condition selects the shared state worker
and how do the jobs propagate its result?

## Evidence

Addresses are linked ELF VAs. The two scheduler LEAs put the callbacks
in RSI. Each range has a unique intersecting FDE.

| Latch | LEA | Callback extent | FDE | LSDA | Raw | Outside fields |
| --- | --- | --- | --- | --- | --- | --- |
| Lock | 0x4f0aecf | 0x5660430..0x56606f2 | 0x13686e0 | 0x3bc27c | 648/706 | 635/635 |
| Spin | 0x59e8f00 | 0x566b2d0..0x566b60f | 0x136a07c | 0x3bd49c | 764/831 | 748/748 |

At entry the jobs take and clear one pointer at job+0x88 and job+0x80
respectively. On the worker TLS path both follow state+0x450, compare
inner+0x28 (height) against inner+0x10, and skip computation on inequality.
The skipped path initializes RAX to 2^63. The equality paths at 0x56604a0
and 0x566b340 call [the shared worker](../RE-012-node115-quorum-worker-5484670/)
with state+0x450. The result starts at RSP+0x78. An Option over its
128 bytes explains the first-word niche. The other word at inner+0x10
has no proven source name. This predicate alone does not identify a
protocol transition. The prior result can hold a boxed panic, whose
dynamic vtable is unknown. The LockLatch path calls 0x565be80. The
SpinLatch path can call 0x5bc0de0 and 0x5bc2520.

## Implementation and comparison

[jobs.rs](jobs.rs) adds a single borrowed state to the worker probe.
The second pool use, thresholds and memory cost come from the
[quorum jobs](../RE-012-node115-quorum-jobs-565cfe0/). Eight CGUs
and hidden visibility enable a simultaneous match for the worker.
Two builds reproduce all three exports. Omitting the two node inliner
options yields 544 and 674 bytes. The helper boundaries remain opaque.

[census.py](census.py) transfers the sibling jobs' 17 and 20 destinations
in compiler relocation order, replacing only the call to the closure
with the shared worker. PC32, PLT32 and GOTPCREL use S + A − P.
Worker GOTTPOFF becomes a sign-extended immediate at −0x488 by the
AMD64 initial-exec to local-exec relaxation. Panic TPOFF32 uses −0x460
and addends zero and eight. [census.json](census.json) includes unplaced
bodies and difference offsets, object relocations, direct and GOT
bindings, Location path suffixes and coordinates, rejected builds,
CFI and LSDA. The two exception tables match all 116 bytes. CFI matches
outside CIE, start and LSDA pointers. The verifier checks the personality
slot, 54-byte assertion and registry.rs and job.rs panic locations.

[bodies.bin](bodies.bin) holds the two placed bodies in table order,
1,537/1,537 bytes equal with no masks. Both are vendored-crates windows.
The 613 worker bytes are checked again and counted only by the worker
packet. This is a reconstruction with known placement, without a full
linker layout or whole-component claim. Controls reject 1,537 single-byte
mutations, four length changes and 33 wrong bindings. Thread behavior,
panic payloads, worker helpers and global unwind layout remain open.
No gate change.

### Cleanup twins

The calls at 0x4f0b0ad and 0x59e907f lead to 0x4f35c20..0x4f35d0c
and 0x5a574d0..0x5a575bc. The two 236-byte object exports are byte
identical. Four allocator references and one unwind call bind the same
destinations at different distances. They agree on 216 and 221 bytes
before placement and all 236 bytes each afterwards. FDEs 0x130e6bc
and 0x13a8ab8 and 16-byte LSDAs 0x384958 and 0x3e7948 are checked
separately, including 472 more mutations and four length changes.
The twin records carry no additional registration credit. Next identify
the writer of inner+0x10 and confirm its relationship to height.

## Reproduce

From repository root on Linux x86-64 with cached locked inputs. Probe
settings include opt-level 3, overflow checks, v0 symbols, the pinned
compiler's unstable visibility flag, ThinLTO and linker=true. No
probe or capture execution. Use fresh outputs. Add --write to the
first census command to regenerate the packet. [offline.log](offline.log)
records tool versions and focused checks.

```sh
d=research/work-items/RE-012-node115-height-jobs-5660430
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
for i in A B default; do
    mode=$i
    case $i in A|B) mode=selected;; esac
    bash "$d/build.sh" "work/heights18$i" "$mode"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
python3 -B "$d/census.py" --builds work/heights18{A,B,default}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_rayon_bridge_jobs_115 tests.test_node_runtime_cold_quorum_closure_115 tests.test_abci_compact_root115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
