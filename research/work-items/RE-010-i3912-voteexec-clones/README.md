# RE-010 · #3912 · Alternate iterator in the VoteGlobal EE snapshot

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The question left open by RE-010-i3912-voteexec-queue is how the second
segment of the deque clone copies its elements. That packet established
the record layout from the ABCI visitor, the EE arm and the snapshot
sources independently. It also preserved two failed parent comparisons.

## Reproduce

Run from the repository root on Linux x86-64 using rustc 1.95.0, the
hydrated #115 ELF, repository vendor paths and bytes 1.11.1 in Cargo's
local cache. No captured program is run.

~~~sh
p=research/work-items/RE-010-i3912-voteexec-clones
sha256sum -c "$p/MANIFEST.sha256"
sh "$p/replay.sh"
# Check the archived objects directly, without compiling
python3 "$p/verify.py"
python3 tests/test_action_wire_voteexec_clones_115.py -v
~~~

Two separate clean builds produced the four identical archived ELF
objects. offline.log records comparison of both outputs and three tests.
The two cfg warnings come from the vendored allocator crate. clone.rs uses
the independently reconstructed Item, snapshot and apply_ee unchanged.
The build uses the project's tikv-jemallocator 0.6, overflow checks,
ThinLTO, v0 symbols, rustc source path remapping and four codegen units.
The vector-only control uses sixteen units. The same vector code under
four units differs in its unwind padding. The four .bin files are complete
unlinked rustc object members. Selection uses Rust symbols. No bytes or
relocations are edited. To regenerate after a deliberate source change,
run build.sh with a fresh output path and verify.py --build PATH --write.

## Observed evidence

State snapshot 55ea030 passes +3748 to 5b40120 and +3760 to 5845e40.
The latter calls 4fdbd10 at 58460f8 and 561b850 at four other sites. The
source snapshot refers to the same two clone symbols and the compiled
deque body calls the corresponding iterator and callback symbols. The
full .text direct-reference scan and RELATIVE check find no other caller
of the candidate. Computed calls remain possible. The field order is
consistent with the independently inferred L1ToEvmErc20Transfer and
SendToEvmData in RE-011-alt-evm-decoders. The EE queue is shared state.
The helper is a rust-core specialization, with no exclusive action-wire
ownership inferred.

| Start | Function | Size | Raw equal | Equal outside ELF RELA | Role |
|---|---|---:|---:|---:|---|
| 4fdbd10 | Cloned::try_fold with Take and Enumerate | 1290 | 1282 | 1282/1282 | sole proposal |
| 5845e40 | VecDeque::clone | 1203 | 1155 | 1147/1147 | caller control |
| 561b850 | FnMut::call_mut | 481 | 475 | 473/473 | sibling control |
| 5b40120 | Vec::clone | 950 | 931 | 926/926 | state control |

All four comparisons cover whole STT_FUNC sections and target FDEs with
matching CIE, range, CFA, personality, LSDA and types. The proposed range
is [4fdbd10, 4fdc21a). The only normalized fields come from two original
ELF RELAs. R_X86_64_PC32 at offset 1280 selects 64a0dc8, whose
enumerate.rs path and line 141 column 17 agree with the source Location.
R_X86_64_GOTPCREL at 1286 selects 64df520, resolved to 1681da0 with
the addition-overflow message. Both use addend -4. Mutation tests reject
every individual byte change, either omitted relocation, swapped slot,
wrong location, wrong offset, kind and addend.

The indirect calls at 4fdbe39 and 4fdc09d use the runtime Bytes clone
slot. Their concrete table depends on the value. The parent and state
controls do not claim all referenced helpers, links or types. No credit
is requested for the three controls, the enclosing executors, a complete
node build or any acceptance gate.
