# RE-007 · #3920 · Which component owns the disputed DEX operations?

Linux x86-64 node #115 only. The artifact is `artifacts/node/115/hl-node`, 105,896,032 bytes,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Coordinates are ELF virtual addresses with exclusive FDE ends. All target reads are static.
Only the independent Rust probe and the analysis scripts were built or run.

## Results

[The decisions](decisions.tsv) separate a proposed operation owner, the immediate consumer
or use, and the registration at the [earlier review](../RE-007-i3920-dex-ownership-review/).
The 579 registered first-party DEX windows there belong to revision
`f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`. The 27 leads outside its union
and 42 distinct then-open direct callees overlap at nine addresses. This review covers those
60, 14 disputed entries and seven related controls, totaling 81 unique FDEs and 234,319 bytes.
These are review counts. They do not measure matched implementation bytes.

[The separate registry check](registered.log) at
`0322ece6468d8e050a4cdd7c50ffac8d6f66ef17` found 576 first-party DEX windows
(14 added and 17 removed), 34 of the 81 reviewed FDEs registered somewhere. The inferred
role can differ from the shard or from the owner of an enclosing type. The two former open
registry roles in the 60 are the MainOrHip3 reader `0x1e14ba0` and the shared token
deployment checks `0x3c48b40`. Both were registered by that later revision. Of the
two disputed operations with previously unassigned boundaries, the approval switch belongs
to DEX and the constructor to risk. The later registry agrees. Ten additional roles remain
open. No new first-party registry operation was confirmed in that remainder.

### Evidence and reproduction

From the repository root with Python 3 and Capstone 5.0.7, run the following. The first
two scripts require the local image and the committed sibling audit. They do not require
Git history. The Rust rebuild also needs rustc 1.95.0, its x86_64-unknown-linux-gnu target
and GNU ar. The registry history check is optional.

~~~sh
q=research/work-items/RE-007-i3920-ownership-decisions
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/verify.py" --self-test >work/ownership.log
cmp "$q/offline.log" work/ownership.log
python3 -B "$q/bool_proof.py" >work/parse-bool.log
cmp "$q/bool-replay.log" work/parse-bool.log
python3 -B "$q/bool_proof.py" --rebuild
python3 -B "$q/registered.py" --revision 0322ece6468d8e050a4cdd7c50ffac8d6f66ef17 >work/registered.log
cmp "$q/registered.log" work/registered.log
python3 -B "$q/registered.py"
~~~

The last command projects the current working registry. The normal review checks every
saved table byte. `--emit work/ownership-tables` regenerates the tables in scratch.
The historical projection checks the interval and authenticated target-body digest of
each present row. Source comparison is limited to the formatter below.

[offline.log](offline.log) and [linux.log](linux.log) have identical digests for all seven
tables. The Linux verification ran in the isolated work area against the #115 image and
read-only tools at `e1b9eb118c4697035519f3fb759cb368a164c6ea`. The Mac cross-check
used the checkout initially at `9a2a6afe921c4a56ff61f620fda1fd5f4cac156f`.
The two input tables from the earlier review are pinned in the verifier. The previous
audit itself is unchanged.

## Changes to the registry

The [Linux recheck](applied.log) uses the proposed changes over
`6eb6ea6214946a22d170e4ce03ab2704089e45fe`. The historical ledgers above
remain intact. The three tag-52 wrappers retain their source bodies and
relocations. They now belong to vaults, and the two probes check the new
owner. Each wrapper reproduced twice with 713 of 713 fixed bytes and
16 resolved relocation destinations. The only replaced comparison is
`0x543c4f0`. Its new row in `dep-rust-core-parse-bool-543c4f0.json` uses
the compiler's core formatter with one literal relocation and retains
the original differing-callee record under `prior_candidate`.

The [DEX inventory](../RE-007-node115-dex-registry-function-inventory/)
and [vault inventory](../RE-001-i3925-vaults-function-inventory/) record
the resulting ownership counts. The DEX catalogue compared 582 same-size
windows, including 146 raw-equal and 434 additional relocation-qualified
functions. The two filtered key collectors still differ by 61 bytes each.
A batch fold differs in size and the DEX constructor has no registration.
The identity gate stays open.

The five focused suites in the log passed 17 tests. A separate archive
test reported five stale historical references. The same five IDs were
present before these changes. None belongs to the four moved functions.
The last line records a second pass of the archive verifier's `stale`
check using the unmodified registry, record tables and bodies from Git.

## Ownership findings

### A 25-byte core formatter is unrelated to PerpDex

The first-party registration `node115-dcopy-543c4f0` used the same instruction shape
as the PerpDex expectation at `0x53d57f0`. Both methods accept a formatter and forward
14 bytes. The source literal at `0x7c83b1` is `struct PerpDex`. The subject
`0x543c4f0..0x543c509` points at `0x928c00`, exactly `ParseBoolError`.
Its only RELATIVE slot is `0x64aae38`, offset 24 of the zero-sized, alignment-one
table at `0x64aae20`. The only decoded RIP-relative LEA naming that table uses RCX at
`0x56557ee` in `0x5654bf0`. It follows the 19-byte CLI key `disable-delegations` and
sets up a panic with `node/src/hl_node.rs:139:9`. Length checks for four and five plus
literal comparisons against `true` and `false` precede the unwrap-failure branch at
`0x5655aa4`. The immediate consumer is node-runtime. **The method comes from rust-core.**

[boolean.rs](boolean.rs) simply parses a flag and unwraps it. A retained function pointer
makes the compiler keep this route. The Rust 1.95.0 standard library supplies the actual
`ParseBoolError` implementation under its original license. Early object-only probes
produced a 21-byte formatter tail-calling write_str. A no_std static archive would also
need a panic handler. Building the ordinary static library through final ThinLTO inlines
that forwarding step. The [Linux](bool-linux.log) and [cross](bool-build.log) compilations
give the same [compiler object](formatter-object.hex) with a named core Debug STT_FUNC.
[The proof](bool-proof.json) checks its one PC32 at +14, addend −4, symbol pointing at the
exact 14-byte string, plus a 64-bit reference at +24 in the compiler's Debug table.
The [unplaced compiler function](formatter.hex) equals 21/25 raw and 21/21 outside that
field. Resolving the emitted PC32 gives 25/25 equality. [Replay](bool-replay.log)
rejects 25 single-byte changes, seven relocation or data substitutions and a removed
field. The replacement is a dependency comparison. It adds no first-party credit.

### Tag 52 uses a vault as receiver

All three global dispatch tables subtract 20. Entry 32 selects a straight-line arm
reaching the relevant lookup. Each tests for success tag `0x1a2` on return.

| Table | Arm | Call | Wrapper | Map | House count |
|---|---|---|---|---|---|
| 0x5fc024 | 0x28cfb5d | 0x28cfbcf | 0x2bef4a0 | +0xa18 | +0x7d0 |
| 0x92246c | 0x538f0ff | 0x538f171 | 0x54cb650 | +0xa18 | +0x7d0 |
| 0x9226b4 | 0x5399f1f | 0x5399f91 | 0x54cb960 | +0x1588 | +0x1340 |

The two Locus writers at `0x5480cc3` and `0x5481c73` pass exactly these map offsets
to `0x5673e00`, which writes the three-byte key `vlt`. Its collector `0x52d78b0`
calls `0x4d7ee30`. There, `vault_user` names +0x8c and `always_close_on_withdraw`
names +0xb6. Each wrapper searches by a 20-byte address at action +0x50. Its tree
steps by 0xb8 per value and the 0xd0-byte ring rows put the value at +0x18.
A miss returns error 7. On a hit the wrapper passes R13, the selected value, as RSI
to `0x44ad030` through `0x64e7998`. The first clearinghouse goes in a separate
context via RCX. The callee reads +0x8c and writes +0xb6 on the RSI receiver.
This identifies **vaults** as the operation owner and exchange as the dispatcher.
The inlined `clearinghouses.rs:11:29` guard explains the original attribution.
See [the named writer](../RE-010-node115-vault-withdrawal/vlt-write/),
[modify](../RE-001-node115-vaults-behavior-gates/),
[lower lookup](../RE-007-node115-dex-registry-vault-lookup/) and
[upper pair](../RE-007-i3920-dex-registry-upper-vault/).

### The two open direct targets belong to nested state

**Risk** owns the reference-oracle configuration operation `0x42096d0`.
Three nested JSON serializers identify its receiver independently. Clearinghouse
`0x4482170` names `oracle` at +0x148. Oracle `0x38b8ba0` names `ror` at +0x18.
ReferenceOracle `0x3670400` names `roc` at +0x40. The sum is +0x1a0, exactly the
receiver adjustment in all four callers. Writer `0x4207c20` names `d` at +0x20
and `kto` at +0. The callee stores at +0x20, +0x28 and +0x30 through +0x32.
The [price computation](../RE-007-i3916-risk-oracle-price-compute/) receives
Oracle+0x18 via `0x2d198ac`, searches its +0x40 map and consumes the matching
defaults at +0x60, +0x68 and +0x70 through +0x72. The signed registration path
zeros R8D at `0x2c46dc4`. The slot handler saves it, then `0x38b423a` skips the
configuration call at `0x38b42a1` on zero. This static edge is conditional.

**Orderbook** owns the TWAP operation `0x5a1e320`. The only two detected callers
`0x5aed910` and `0x5aedc50` index 0x200-byte rows and pass +0x188 as RSI.
Each of three [PerpDex writers](../RE-008-i11389-p12-perpdex-rmp/) writes the
literal `twap_tracker` for this offset. The target searches two maps via
`0x57f4ac0`, passes the tracker into `0x5a10870` at `0x5a1edac`, and that
routine calls heap push `0x4ecb990` and order insert `0x4dd1790`.
See [start and heap](../RE-006-node115-twap-advance-source/start-tracker/)
and [tracker writers](../RE-006-twap-heap-38cb000/). The parent registry wrappers
remain consumers. These ownership findings do not supply rebuilt bodies for either target.

### Two former boundaries, shared readers and freeze scheduling

* `0x448cd50` has the same three callers as the two approval-flag setters. Each
  calls it through `0x64e7c98` after sibling sites using `0x64e7c88` and
  `0x64e7c90`. The MainOrHip3 serializer writes `ss` at +0x90, matching
  +0x378 + 0x90 = +0x408. A missing map or Main returns 0x19e. A new key at
  length 10,000 or higher produces `too many users` and 0xf0. The disable
  path writes niche byte 2. Enabling an absent value writes a zero word.
  This is a DEX approval toggle.
* `0x44d9510` constructs the risk FundingTracker. At `0x446a6e4` the caller
  supplies rsp+0x140 as output. It copies 0x170 bytes to rsp+0x7e0, which is
  +0x18 into the 0x200-byte object handed off at rsp+0x7c8. The three writers
  at `0x2895bb0`, `0x4201050` and `0x535f0d0` all spell `funding_tracker`
  for +0x18. The next field starts exactly at +0x188. Funding serializer
  literals independently confirm the nested type.
* Seven MedianStreamTracker readers and two nested sequence visitors use a
  relocated descriptor with the explicit three-element type name. Each of
  the four scalar readers has a single detected parent FDE loading
  `risk_free_rate` and the one-element ValidatorL1StreamTracker descriptor.
  The other three have two parents each, reached through ReferenceOracle
  `ktm` with a `ReferenceOracleKey` path. The sequence visitors have one
  incoming reader each. Generic ownership follows the foundation type rule.
  Exchange and risk are the respective use sites. The later registry assigns
  `0x334d170` to exchange and the other eight to foundation. All leave DEX.
* The two checks `0x2bee670`, `0x54c9a90` and sibling `0x54c9b80` update
  +0x10e8 or +0x1c58. The serializers at `0x55fd123` and `0x55fc683` bind both
  offsets to `scheduled_freeze_height`. The exact height comparison at
  `0x5a6dbd2` branches into the freeze-height assertion at
  `l1/src/exchange/exchange.rs:607:17`. This is exchange state, with a
  [bridge comparison allocation](../RE-011-i3917-freeze-height-10e8/).
  Source-module authorship of the setter itself is unresolved.

### Three copies of order admission

`0x2753840`, `0x5aed270` and `0x5aed4a0` test quantity, the asset set, the
row kind, risk through `0x4488820` and the user cap. The [writer](../RE-007-i3916-clearinghouse-pretty/)
identifies +0x4c8 as `halted_assets`, +0x378 as `moh` and +0x60 as
`user_states`. Its child names +0xb0 as `users_with_positions`, giving +0x110.
The [limits writer](../RE-007-node115-hip3-record-source/limits-wire/)
binds `max_n_users_with_positions` to +0x378 + 0xf8 + 0x28 = +0x498.
The three callers per copy and mode bytes +0xb99 or +0x1709 are checked.
Route the admission policy to orderbook with risk and DEX inputs.
The [later matching proof](../RE-007-node115-hip3-order-check-wire-id/)
supersedes the earlier [unmatched experiment](../RE-007-i3920-dexreg-elig-check-partial/).

## Scope of the screen and controls

[Witnesses](witnesses.tsv) record 594 concrete checks. [Parents](parents.tsv)
scans inter-FDE E8/E9 and FF15/FF25 paths, including 14 supporting readers
and setters. A byte candidate must decode at a real instruction start.
[Callees](callees.tsv) and [Locations](locations.tsv) expose the direct
destinations and Rust source Locations independently of any owner labels.
The `field` decisions use named state, `caller` and `shared` are work-routing
inferences from those edges. A `dependency` identifies a supporting specialization.
They do not identify every recovered source module. Relevant independent work covers
[margin search](../RE-007-node115-margin-search-users/),
[exchange fill application](../RE-010-i3919-exchange-iter-records/),
[TWAP removal](../RE-006-node115-twap-removal-event/),
[category collectors](../RE-015-i3921-perp-categories-115/),
[HIP-3 registration](../RE-010-node115-dex-disable-precedence/),
[sub-deployer retain](../RE-010-node115-sub-deployer-table-insert/) and the
[type conventions](../RE-001-node115-function-owners/type-owners.tsv).
The unresolved ten include four collection helpers, three related global
handlers, one two-caller path, one shared threshold check and one gas-price helper.

The 579 baseline FDEs have 7,393 direct or resolved slot transfers to 1,499
distinct FDE starts. Of these, 79 sites reproduce the prior 42 open callees.
The other [903 recorded sites](transfers.tsv) divide as follows.

| Sites | Static result |
|---:|---|
| 315 | PLT jump to the import slot for _Unwind_Resume |
| 115 | RIP-relative import slots, 104 memcpy, nine bcmp and two memcmp |
| 56 | Register calls, 47 memcpy, two bcmp, four memcmp and three MessagePack marker calls through 0x64e4728 to 0x33f9800 |
| 348 | Signed 32-bit [local branch tables](jump-tables.tsv), 330 different bases |
| 69 | Formatter forwarding via caller-supplied table slot +24, including the CLI formatter |

The register analysis walks decoded predecessor branches and local table
destinations backward to matching definitions. Every reaching load must agree
on one slot or table. Four tables have multiple reaching LEAs to the same base.
The 21,054 entries counted across sites are maximal contiguous runs of signed
displacements to instruction starts inside the caller, including repeated bases.
They establish local-table candidates. They do not prove exact index bounds,
runtime reachability, every exception edge, all callback destinations, linker
interposition or foreign uses through arbitrary pointers. The 69 dynamic
formatter method addresses remain open. No additional DEX operation was
identified by these sites.

The static suite rejects 25 controls covering mismatched owners, field and
slot substitutions, lost parents, import changes, wrong indexing, method
offset and missing direct coverage. This partial scope and the independent
formatter build provide no whole-node equivalence or gate claim.
