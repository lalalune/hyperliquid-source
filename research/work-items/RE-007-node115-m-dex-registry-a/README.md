# RE-007 #3920 • DEX registry book entry constructor

Can independently authored Rust reproduce the empty entry passed to the
PerpDex book append, including argument order and thread-local side effect?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial inspection bf0aa906413e5f939677e90712503e713629347f, overlap recheck
e19bacc9b70d89f3363025e9c1c03c364461c88c. MIT. Offline only.

## Issue and previous work

Valid remaining work for lalalune/hyperliquid-source#3920 based on the local
issue link in dex-registry-sub-deployer-handoff-115 and the 3/4 gate row in
docs/PROGRESS.md. Hosting status was not queried. Initial byte coverage had
no dex-registry extent mismatches. The old scope-closure lead 0x4527670 is
already registered. Its closure list also identifies this constructor.
RE-007-i3920-dex-registration-commit traced the TLS sites, and
RE-001-core-adapters-38ed080 covered paired cleanup. Neither the windows nor
extent_mismatches in research/catalogue/byte-coverage.json overlap this FDE.
Seed candidates supply no inferred addresses. New here are the complete Rust
constructor projection, object body, and static comparison of both generated
and target stores. No registry edit or milestone credit.

## Replay at repository root

```sh
set -e
p=research/work-items/RE-007-node115-m-dex-registry-a
mkdir -p work/mdex
python3 "$p/replay.py" > work/mdex/replay.log
cmp "$p/offline.log" work/mdex/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation used `python3 "$p/replay.py" --save > work/mdex/log` and
`cp work/mdex/log "$p/offline.log"`. Replay invokes
`rustc +1.95.0 --edition 2021 -O --emit=obj "$p/book.rs" -o work/mdex/book.o`
and the same flags for work/mdex/swapped.rs. Compiler 59807616e, Python
3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU binutils 2.42.
Inspection used `objdump -d -Mintel --start-address=0x38cca40 --stop-address=0x38ccc1d artifacts/node/115/hl-node`
and `readelf -rW artifacts/node/115/hl-node`.
Preflight make doctor ran and make verify stopped at the preexisting
tools/elf_index.py packet digest mismatch after artifact and import checks.

## Observations and inference

ELF VAs, half-open FDEs from work/index/node-115-fde.tsv. Caller
[0x3f10940,0x3f109b2) calls [0x38cca40,0x38ccc1d) at 0x3f10952 with a
stack destination, scales the insertion index by 9 then 32, and sets EDX
to 288 before the copy. The constructor stages two 32-byte empties and
a 56-byte block before testing FS at TLS offset -1104 plus 16. With flag
one, the pair at FS[-1104] goes to +112 and +120 and its low word increments
modulo 2^64 in TLS. RDX goes to +264, RSI to +272 and +280 is zero.

Replay follows straight-line initialized-path data flow through RET using
eight-byte lanes. It compares all 36 destination lanes and two TLS lanes.
It abstracts the empty table pointer after checking the RELATIVE addend at
0x646f048 and object table relocation against 16 all-ones bytes. Stack and
TLS bases are symbolic. Swapping Rust inputs changes lanes 33 and 34.
Removing the target INC from an in-memory disassembly control changes the
first TLS lane. No captured code runs.

Vec, VecDeque, map and row types model constructor layout only. The 136-byte
row follows the Half evidence referenced by RE-001-core-adapters-38ed080.
The first index cleanup at 0x38eea60 uses an eight-byte bucket scale and
24-byte vector elements. Actual payload types, hasher and ownership remain
open. The generated object uses a separate random key call on cold entry,
where #115 calls 0x3f11000. Cleanup loops and helper bindings also differ
(target calls 0x38eea60 then 0x38ed080). Cold and unwind paths are included
in raw hex but outside the lane comparison. No byte masks or alignment,
no helper, data, whole-function or ELF identity claim. candidate.json is
for coordinator review as extent-mismatch only, 476 source vs 477 target.
