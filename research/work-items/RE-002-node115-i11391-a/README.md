# RE-002 #11391 · Linking #115 startup registrations

Foundation, whole-node acceptance. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed base `45bdeafe4ff102700e1fd6186ba8396f6b380345`. All addresses are ELF VAs.

Can native source-unit order and the std initializer priority reproduce the
dynamic relocations for both startup arrays without using the target slot
list as linker input?

## Evidence

Change types: non-ui

Proof of change: The [census](../RE-001-node115-init-array-census/README.md)
reads target slots. The [integration audit](../RE-002-i3929-rr04-data-and-executable-integration/README.md)
accounts for destination windows. The [atexit analysis](../RE-002-node115-elf-init-atexit/README.md)
follows teardown calls. This experiment instead builds the registrations
from unit identities and compares the actual linker output. [Candidate](candidate.json)
is for data review only. No code, gate or registry credit is added.

Test results: From the repository root with the supplied work/index/node-115-fde.tsv,
Python 3.12.3, pyelftools 0.32, rustc +1.95.0 (59807616e) and its GNU-flavor
rust-lld 22.1.2, run the following offline. The first line regenerates the
candidate from LLD and can be omitted for verification. No linked image runs.

```sh
p=research/work-items/RE-002-node115-i11391-a
python3 -B "$p/replay.py" --emit >work/i11391-build
python3 -B "$p/replay.py" >work/i11391-replay
cmp work/i11391-replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the two builds, raw records
and mutation test. [Replay](replay.py) specifies the full rustc object commands,
generated declarations, placement script and PIE link. Preflight at
`bf0aa906413e5f939677e90712503e713629347f` passed make doctor.
After a timeout, make verify reached the known packet mismatch for
tools/elf_index.py. That input is unchanged here.

## Observations

The two RocksDB/Snappy linked-comparison reports (source-link and text-tail)
supply 164 distinct units with a single-build startup._GLOBAL__sub_I_ entry.
Rank each unit by its earliest single-build text record. In 148 cases this
precedes the initializer. For 16 the initializer itself gives the rank.
Cold fragments do not qualify as registrations. CRT object records, std-table-link,
blst-portable-link and jemalloc-source-link supply the other five identities.
All 37,814 destination bytes pass their existing source hashes, with 167 full
FDEs and two CRT object symbols. The model uses only symbol placements for
the link. Its Rust function pointers represent ELF addresses only.

At 0x63f36c0 the fini slot points to __do_global_dtors_aux. At 0x63f36c8
the init slots hold std argv, frame_dummy, BLST __blst_cpuid, the 164
RocksDB units in predicted order (3 through 166), and jemalloc_constructor.
These are relocated values. The 1,352 on-disk bytes are zero. Four dynamic
tag values agree. The entire .rela.dyn prefix [0x6be8,0x7bc0) matches the
LLD output, 169 consecutive 24-byte R_X86_64_RELATIVE records, no masks.

A preliminary single-object control gave zero differences because the
compiler emitted argv first even without priority. Separate objects fix
native-before-argv input order in both builds. With .init_array.00099
from the [std source proof](../RE-002-node115-std-argv-init-source/README.md)
all records agree. Ordinary .init_array changes every init record and
preserves fini. Swapping only cache and convenience addends in memory
causes mismatches at precisely slots 3 and 4.

## Inference and limits

The observed text order suffices for RocksDB registration order. Cross-library
ordering, base address, external symbol VAs and priority sorting are explicit
model inputs. Other priorities or earlier argv placement could yield the same
output. This does not prove original archive extraction order, unique flags,
runtime effects or whole-ELF identity. A next test would link original rebuilt
archive members with their own registration sections and no explicit ranking.

The supplied #11391 startup checklist is stale on this revision. CRT object
windows include _start, native-text-link covers the tail, i11391-text-head-identity
accounts for all nine ABCI functions, and keccak-version-compare cannot
distinguish the two releases. The patch analysis already corrects LTO to thin.
The generated native row reports 12,353 windows and 7,132,888 equal bytes.
A fresh catalogue-check and full issue acceptance remain coordinator checks.
