# RE-010 #3920 RegisterAsset pair and perp entry commit

Component dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base a37bd6b6b325f1c9757a3780c5fd9e7398b74a88.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/pair-commit/replay.sh`.
The log records locked offline builds, tool versions, actual FDE ranges,
selected ELF VA instructions and bytes, relocations, result digest and tests.
Only independent Rust and static analysis ran.

Proof of change: The base stages a schema but cannot compile the pair
fixture. DexRegistry::register_after_stake now joins [that projection](../creation-schema/README.md)
with the asset step and final storage. The
[prior rule study](../../RE-007-node115-asset-registration-caller-name-rules/README.md)
identifies the intermediate caller. Here we trace the enclosing caller,
the new entry's stored words and both vector writes.

* At 0x446a7b7 the new arm calls 0x38b4bf0 with clearinghouse in RSI,
  perp in RDX and context in RCX. It boxes 0x200 bytes of perp first,
  then 0x510 of clearinghouse. Its selector is zero, pointer and context.
  The other route at 0x2c46c14 supplies one, stored PDI and context.
* At 0x2c46dc7 slot 0x64e7c38 enters 0x38b3f90 with R8D zero.
  The indexed route selects live rows. The direct route uses the staged
  allocation. 0x447d760 receives the selected clearinghouse and Main.
  Its success words go to R8/R9 of 0x446bf60. Either failure bypasses
  commit, freeing a new pair. Rust preserves callback errors and borrows
  existing rows in place. No rollback of external effects is assumed.
* Success at 0x446c1ba stores R13 then R14. The caller loads RSI/RDX at
  0x38b421b. 0x3f10940 keeps both through the call to 0x38cca40. This
  constructor saves RDX in R14 and RSI in R15, writes them at +0x108
  and +0x110 respectively, then clears +0x118. The leading perp vector
  gains a 0x120-byte entry. The guard at 0x38b4235 skips optional insertion.
  0x38b42a7 forwards the selector on status 0x1a2.
* At 0x2c46e1a slot 0x64e7c48 enters 0x38b4550. Tag one returns the
  same PDI directly. Otherwise the load at rsp+0x258 reads clearinghouse
  +0x50, checked against its vector length. Mismatch drops both rows
  and returns 0x194. Success pushes the clearinghouse first (growth slot
  0x64e6118), then the perp (0x64e60c8), releases the 0x710 allocation
  and returns the index. The Rust paired slot represents the two logical
  writes under the preceding length invariant.

## Comparison and limits

Test results: Eleven tests pass per profile. The release driver sweeps all
65536 status words independently at each callback with the other passing,
for four new indices and one live pair. All 655360 traces agree with the
static projection. Early index validation changes 393216 traces, skipping
the second rejection changes 327672 and dropping the index check changes
six. Success fixtures check (41,42) becomes (42,41,0), prior entries survive,
and SetOracle authority does not confer RegisterAsset. Error bytes after
the tag use synthetic 0x5a. An out-of-range live PDI yields a checked
Rust error in place of native unwrap failure. The schema replay also
passed 4096 cases on this revision.

Only the three tail words are represented. Existing metadata imports
start with no projected assets unless populated separately. Constructor
state, asset validation and clearinghouse mutation are supplied externally.
The logical model assumes initialized Main, valid selectors and read-only
validation. No TLS initialization, allocator, unwind, physical layout,
compiled placement or full gate claimed. Next bind the clearinghouse
append at 0x446c120 to the same successful result.

Rebase onto 0671e11162d6768e20af4451de9129f5a7707382 included 830f7c7ac.
The original empty vectors for the Main guard and cap set failed with
E0308. Both new fixtures now use Default for those fields. Replaying
creation-schema produced the same output stream SHA-256
f9d02138738c44cff7a10af7b47b2d4f54bb2edf79b2125e425f7032735dc9ac.
Its historical log is preserved.
