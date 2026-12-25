# RE-011 #3922 · node #115 fee-history reward sort linkage

Component evm-rpc, worker part-evm-rpc-03. Linux x86-64 ELF VAs,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested base 9db3ecb8aeb997a60d0e196669550811521923cf. Packet only.
The question is whether the actual block_rewards monomorphization predicts
the outstanding entry and small-sort fields and the cleanup used by that sort.

## Evidence

Change types: non-ui

Test results: run from repository root with Python 3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0. The verifier builds lib.rs twice in
temporary work directories with four codegen units, opt-level 3 and overflow
checks. It compares selected outputs and reads the captured ELF statically.
No captured execution. Cargo tests use two jobs.

```sh
make doctor
make verify
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-fee-history-reward/Cargo.toml --target-dir work/03/tests
p=research/work-items/RE-011-node115-part-evm-rpc-03-proof
python3 "$p/verify.py" >work/replay-03.log && cmp "$p/offline.log" work/replay-03.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Baseline make verify exited 2 in verify_packets.py with
“Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs”.
No repair attempted. rust.log retains the 14 passing test results.
offline.log records pre-link hex, ELF RELA fields, raw differing offsets,
target hashes, disassembly, predictions and both corrupt inputs.

The crate has one no_std library unit using core and alloc, no external
dependencies. build_reward_rows zips and checks cumulative differences.
block_rewards sorts by u128 reward then passes the last receipt total
to select_ordered. tests/contract.rs checks arithmetic and cursor boundaries.
tests/native_emulation.rs compares against the existing reward-emulation
packet's interpreted vectors. These tests do not check emitted helper linkage.

## Observations and comparison

The FDE index supplies record locations. verify.py decodes the actual CIE
encoding, PC and extent and checks local branch destinations in the five
sort bodies. In the fee-history future at 0x2a1fd20, 0x2a21200 compares
against 21. Below that threshold the sort dispatch calls 0x26ce540
(already 172/172), otherwise 0x2a21242 uses the unique RELATIVE slot
0x64e7018 for ipnsort. This agrees with the prior reward-emulation
interpretation of the count. The Rust block_rewards object references
that specialization via GOTPCREL.

Coordinator candidates for the two existing RE-002-i3929-sysroot-sort-vdq-census
rows, using the assigned Rust instead of a generic harness:

| VA | helper | raw equal | after placement |
|---|---|---:|---:|
| 0x57e6000 | ipnsort | 409/411 | 411/411 |
| 0x53e4790 | small_sort_general | 1403/1414 | 1414/1414 |

Four fields predict all 13 differing bytes. No masks or binary edits.
ELF type 4 uses symbol or PLT address plus addend minus field VA.
Type 9 uses the GOT slot in the same formula. All addends are -4.
The verifier locates quicksort by a unique relocation-free object span
[0x140,0x465) in .text before testing the entry jump. The same unique
search uses small-sort's first 0x566 bytes, ipnsort's first 0x88 and
the full heap body. Panic identity uses the registered sysroot-call-link
peer 0x1686060 and its unique RELATIVE slot. memcpy and _Unwind_Resume
use dynamic symbol relocations and the latter's RIP-relative PLT stub.

At 0x57e62d0 quicksort's first 1125 target bytes match after two fields,
including recursion at 0x57e65d2. The small sort jump at 0x57e6308 and
pivot call at 0x57e640b connect those peers. The pivot suffix alone is
ambiguous. We use the registered sort-census-link placement 0x4e64640,
checking 209/221 raw and 221/221 with three self calls. Heap at 0x57e61a0
matches 303/303 raw. These repeat existing peers without new coverage.

The small sort FDE at 0x134c504 matches 72/72 bytes outside the CIE
pointer, function PC and LSDA pointer (three four-byte fields, decoded
separately). Its exception table at 0x3a7004 matches 16/16 raw including
one padding byte. The six-byte panic call at 0x53e4cf4 has a cleanup
at 0x53e4cfc, followed by memcpy and unwind resume. Inference from the
Rust helper and call-site table is scratch restoration on unwind.
Flipping the landing-pad low bit fails table comparison. Substituting
heap for quicksort predicts 14010000 instead of 44020000 and is rejected.

## Limits

Four whole placed bodies, one unequal extent. For quicksort 31 bytes
differ over the common 1145 bytes and Rust emits 1150. Rust reloads
rdx from [rsp+0x28] at +0x465 before the heap fallback. The target
omits that load. The target heap slot resolves independently, but the
last 20 target bytes are excluded from the prefix proof. An earlier
single-unit compile also differed at 359 positions despite equal size.
Next question is which compiler visibility conditions remove that reload.
No claim of original build flags, full future identity, CIE personality
identity, runtime unwind behavior, RPC forwarding or gate completion.
