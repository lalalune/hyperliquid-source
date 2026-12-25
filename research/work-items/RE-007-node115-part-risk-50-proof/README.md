# RE-007 #3916 · Position readers with live Rust map lookup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 2c805381113feb492106d1a1f7125d14f4204835. All addresses are ELF VAs.
No upstream application source or captured execution.

## Question and change

Can the two public reads reach a real user record through the same compiled
lookup and search functions as #115? The [assigned binary](../../../src/node115-risk-position-readers/main.rs)
uses a u64 placeholder whose lookup always returns None. Its opaque crate
is empty. The [registered queries](../RE-007-node115-position-queries/README.md)
also use a stand-in. The assigned binary's source and manifests are inputs
to an earlier digest test. To keep that test intact, the new
[connected library](../../../src/node115-risk-position-readers/connected/src/lib.rs)
imports its actual UserState, SmallMap, Position and default implementation.
It supplies the typed clearinghouse prefix, byte-wise user key, real map and
two reads. The old binary remains unchanged. The library uses the existing
licensed IndexMap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2 vendor trees
from node115-risk-spot-hold-release via locked local Cargo patches.

The [typed key evidence](../RE-002-node115-indexmap-key-link/README.md)
suggested raw byte hashing. The compiler probe retains entry, get_mut and
get_full instantiations to make shared calls visible and supplies a competing
16-byte key. Only the 20-byte specialization is used in the readers.
The probe is compiled only. Tests run the independent Rust library.

## Offline replay

From the root with work/index/node-115-fde.tsv, Python 3.12.3, Capstone
5.0.7, pyelftools 0.32, Cargo and rustc +1.95.0 on Linux AMD64.

```sh
p=research/work-items/RE-007-node115-part-risk-50-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/r50-replay.txt
cmp "$p/offline.txt" work/r50-replay.txt
python3 -m pytest -q tests/test_risk_position_readers_115.py
```

The verifier runs cargo +1.95.0 test --locked --offline -j2 --release
with the connected manifest and a temporary target directory. It uses that
build's IndexMap rlib for rustc +1.95.0 on probe.rs with opt-level 3,
overflow checks, PIE, 16 units, import-instr-limit 40 and save-temps.
[Offline output](offline.txt) records post-ThinLTO object hex, ELF RELA
offset/type/addend/symbol (LLVM suffix stripped for display), target
disassembly excerpts and checks. The twin uses the same object section.
The five original pytest checks passed. make doctor passed. make verify
stopped in verify_packets on src/node115-agent-erase-state/nonce.rs at
the tested base. Before Boat refreshed main it stopped on
../../../tools/node115_lu_bintableinit_caller_6sites.py. Neither is in scope.

## Observations

The catalogue seeds are empty. All five supplied starts were already
registered. The verifier uses the index as a locator and reads nine actual
zR .eh_frame records, checks PC-relative starts and extents, decodes each
whole body and verifies local jump destinations and direct call edges.

* 446bcd0, 44895f0 and 448a370 add 0x60 and call 4716be0. Their other
  direct calls reach 35be560 and 455cb20. Each built call relocation must
  resolve to the corresponding compiled section, including shared callees.
* 4716be0 branches on zero and one entry. The singleton compares 16+4
  bytes at bucket +0x80 and +0x90. The general path calls 4717440 and
  3ee6740, checks the index and scales by 152. The hash call's ELF symbol
  selects the 363-byte body passing 20 to 45927a0 over the same-length
  peer passing 16. A single-key trial instead emitted a 355-byte hash.
* Of 1,794 helper bytes, 1,744 are raw equal. Tree, deque and hasher write
  are exact (146 + 284 + 471). Get, hash and find have 14, 4 and 32 raw
  differences respectively, confined to 52 bytes of actual four-byte
  PC32, PLT32 or GOTPCREL fields. No fields are filled or patched.
* The older placeholder comparison had 657/767 raw equal reader bytes.
  Connected code gives 50/253, 48/253 and 55/261 at equal offsets, counting
  the missing last byte as unequal. The builds are 252 and 260 bytes.
  These are **CFG comparisons only**. The check compares decoded instructions
  and jump destinations after folding two exact sequences. Subtracting
  capacity from zero and negating capacity both set overflow only for
  the minimum signed word. The target retains capacity in r14 across the
  read-only search. Rust reloads it and schedules the base load earlier.
  Both subtract capacity once for head + index at or beyond capacity.
  Direct calls are checked separately. RIP references are compared by
  operand form with target destinations and object field roles checked
  separately, including the static at 64fda80 and its +120 Once word.

## Controls and limits

Release tests cover layout, empty and singleton maps, first and last key
byte differences, multiple users, a physically wrapped sorted deque,
a 32-entry tree, misses, signed minimum, maximum asset and Some(0).
Three independent in-memory corrupt inputs alter the bucket stride, final
key load displacement or ring length displacement. Each must fail after
the clean comparison. No artifact is written back.

Signed size and user identity are inferred from usage. The +0x30 unit,
other state fields, exact dependency provenance, lazy initialization
contents, panic data, indirect call implementations and final placement
remain open. Next compare the fallback initializer against its own FDE.
No new registry candidate, coverage increment, gate or whole-node claim.
