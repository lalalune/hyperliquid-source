# RE-010 #3917 · Outstanding withdrawal signatures and deposit votes

Bridge, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry base `f03b751d6a`. All addresses are ELF VAs. Static comparison
only. No captured executable ran. No gate change.

## Binary observations

| Counter FDE, half open | Caller and call site | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: |
| 0x43523d0..0x435284e | 0x368acd0 at 0x368b33c | 1111/1150 | 1106/1106 |
| 0x4352bd0..0x435310e | 0x368d380 at 0x368dc27 | 1289/1342 | 1282/1282 |

Both calls immediately precede an unsigned comparison against 2199 and
a JA. The first caller is reached from 0x44d7765 on the
[withdrawal path](../RE-011-i3917-bridge-withdrawal-count/). The second
is reached from 0x3f0e6a2 in the
[deposit decision](../RE-011-i3917-bridge-deposit-decision/).
The [inventory](../RE-011-node115-bridge-mapped-inventory/inventory.tsv)
classified the first as bracketed and the second as an open deposit count.
Both now have independent compiled comparisons. The branch on the count
alone does not establish the policy of either whole caller.

## Implementation and comparison

[tally.rs](tally.rs) models a projection to outer values, then one
short-circuit filter per nested map. A payload identical to a decided
payload contributes zero even when the signer voted. Other payloads
in the same record still count if the selected signer is present.
The withdrawal instance checks one signer lane. The deposit instance
selects between two lanes. [add.rs](add.rs) uses the overflow flag and
a saturating fallback for the outer sum. Names and concrete types
are inferences from the tracker models. The exact Rust spelling is unknown.

The previous outlined withdrawal candidate was 1098 bytes. Changing only
the sum to the overflow-flag form gave 1102. Projecting values and putting
the decision on the left of the equality gave 1118, still with two filters.
One combined predicate gave the complete comparison. These experiments
left the earlier packet intact. Its verifier checks that the interval is
free, so its registration precondition applies only before this change.

[records.json](records.json) preserves both body hashes, raw differences,
source symbols, linker fields and destinations. [bodies.bin](bodies.bin)
contains complete linked compiler functions in record order, unchanged.
The verifier follows each probe caller to its own SatSum symbol. It
compares against the actual target FDE and uses only the compiler ELF's
retained four-byte .rela.text fields. The counters have 18 PLT32 calls,
four PC32 references to identical file/line/column records in accum.rs
and filter.rs, and four GOTPCREL references to add/sub overflow panics.
The probe and node GOT values are checked separately. No target operands
are inserted. Both counts qualify after relocation, neither is raw equal.

All six search callees also compare outside 18 GOTPCREL fields resolving
to memcmp at node slot 0x64dfb50. Withdrawal reaches 0x45521d0 and
0x35bd940. Deposit reaches 0x4555910, 0x35be600, 0x35bd570 and 0x4552770.
These 2103 dependency bytes receive no additional registration or credit.
The two counters share the inner B-tree step at 0x37ccf90. The outer
steps are 0x37c5300 and 0x37c7af0. Each source call goes through a
five-byte tree_next jump. The probe iterator implementations behind them
are 32 bytes shorter than the node FDEs. The [recorded gaps](records.json)
prevent treating these calls as full callee equivalence.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2) run

```sh
p=research/work-items/RE-010-i3917-bridge-outstanding-counts
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test -j4 --locked --offline --manifest-path src/bridge/Cargo.toml --target-dir work/bridge-test
make verify catalogue-check
```

[build.py](build.py) uses two fresh scratch copies of the repository's
[locked probe](../RE-011-i3917-bridge-signature-trackers/probe/), the prior
tree_next.rs and count_tests.rs, and this packet's Rust files. Release
settings are ThinLTO, opt-level 3, overflow checks enabled, plus
`-C link-arg=-Wl,--emit-relocs`. Only the independent tests execute.
The probe allocator and outlined iterator are harness choices.

## Evidence and limits

[Offline log](offline.log) covers both builds. Tests cover empty and mixed
storage, amount and address equality, both deposit voter lanes, absent
signers, 2199/2200 and usize saturation. Across eight whole functions the
verifier rejects 4595 single-byte flips, 44 field omissions, 44 redirected
target operands and eight truncations per build. The two registered FDEs
add 2492 compared bridge bytes. No additional twin credit is claimed.
The original build graph, iterator codegen, full caller behavior, dynamic
libc, unwinding, global data and vtables remain open. Next compare the
deposit insert at 0x368d380 including its two voter paths. The bridge
denominator and component identity remain unresolved.

Rerun 2026-12-25: `verify.py` failed on a host with other C runtime files. All 8 bodies, their targets and relocation
rows were the same; only the addresses inside the linked probe had moved by 176 bytes. The check now leaves those three
fields (`probe`, `probe_start`, `probe_va`) out. A changed node target is still refused.
