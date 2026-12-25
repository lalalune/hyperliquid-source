# RE-009 · #3910 · 20-byte checkpoint keys and values

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The comparison uses the ABCI-owned calls reached from
Storage's checkpoint traversal. Ownership and the existing 24 function extents
are unchanged. No node execution, new code interval, data registration, unwind
credit, full component claim or progress gate change.

## Result

Can the 25 unplaced PC32 operands in [raywave42](../RE-009-i3910-raywave42/README.md)
with the same terminal visit and construct methods `0x141b9b0 / 0x141a020`
be selected without looking at those operands?

[All 25 forecasts](forecast.log) match. [The complete bodies](placed.bin)
gain 100 raw-equal bytes. The comparison includes every byte of each caller,
with only the recorded four-byte RELA masks shown below.

| Stage | Raw equal of 20,292 bytes | Remaining fields | Bytes compared after masking |
|---|---:|---:|---:|
| Rust objects | 18,829 | 369 | 18,816 |
| ABCI wave 2 | 19,812 | 123 | 19,800 |
| raywave42 | 20,172 | 30 | 20,172 |
| This packet | 20,272 | 5 | 20,272 |

Nineteen bodies match raw. `0x3c4ff00`, `0x3c502c0`, `0x3c51d00`,
`0x3c589e0` and `0x3c68540` retain their separate value operands. The
other sixteen raywave42 questions, including these five, are outside the
placement scope. [comparison.json](comparison.json) retains all difference
offsets, alternatives, source offsets, sizes, hashes and frame details.
The 24 full ranges agree with FDEs totaling 2,016 bytes. The normalized
CIE, personality and LSDA comparisons agree, with 855 LSDA bytes and 135
call sites. Twenty-two CFI comparisons agree. `0x3c4ff00` and `0x3c589e0`
have 72 versus 68 bytes of CFA tails, differing only in trailing padding.
The unwind comparison normalizes the personality pointer and the FDE LSDA
pointer, compares the LSDA separately and keeps these two differences visible.

## Separation of prediction and measurement

1. [build.py](build.py) recompiles the existing Rust models for maps,
   insertion-ordered lists and sets with both exported and generic entries.
   [order.json](order.json) includes every observed consumer body indexed
   by hash, relocation shapes, section indices and first-use lists.
2. [forecast.py](forecast.py) consumes compiler objects, the prior sealed
   forecast and 58 query extents. It constructs the same redacted view used
   in raywave42. All 45,515 bytes of the 58 functions plus alignment are
   absent. Their FDEs and all LSDAs are unavailable. Both `00` and `cc`
   fills give the same records and reject 174 overlapping reads per fill.
   [exterior.json](exterior.json) contains the disjoint observations,
   compiler matches, constraints and ablations. The first
   [forecast](forecast.json) hash was
   `de15993ca875dad3a2b0fc3dff2c497f1273a78cf573c9dd2a6cf87a3839c4e7`
   before scoring. The program reads no measured operand or registry.
3. [verify.py](verify.py) pins that forecast. It independently reapplies
   wave 2, then raywave42, then the new PC32 predictions to complete Rust
   sections. Only then does it compare against the ELF and published
   predecessor observations. [previous.json](previous.json) matches the
   24 current rows from `fp-abci.json` at `c295616751a1ad74f1c2441cd8f9eb0902e19035`
   and the original raywave42 proposal. The registry is not a replay input.
4. The prior raywave42 comparison already contained observations. In
   particular, the historical [uaR](../RE-009-i11359-compact-locus-uar/README.md)
   and [ust](../RE-009-i11359-compact-locus-ust/README.md) descriptions
   encountered during the investigation mention their respective addresses.
   Treat those two as corroboration. The computational holdout concerns
   access to measured inputs. It does not establish human blinding to all
   earlier project results.

## What order can establish

The 19 rustc 1.95.0 profiles in [build.log](build.log) include independently
retained generic methods and the original exported wrappers. The generic
profiles add six nominal 20-byte key types per family. Traversing consumers by
ELF section index and relocations by field offset, the first uses of distinct
40-byte tables are increasing in every generic object after excluding the
shared trailing length table. Exported maps, sets and lists have 355, 33 and
225 inversions respectively after the same exclusion. The ordering observed in generic methods is specific to these objects.

All twelve map and nine list templates match completely in the generic
3- and 16-unit runs. All three set templates match in the generic 5-unit
run. The other eight generic set configurations miss the required 992-byte
shape. The 3-unit exported set matches that shape while violating the
ordering rule. Multiple distinct nominal types can produce the same body
and RELA shape. Compiler agreement supplies templates and a testable
ordering hypothesis, without proving the target compiler flags or type names.

[cohort.py](cohort.py) groups consecutive aligned FDEs with a shared
final length descriptor. It selects the contiguous descriptor run receiving
the most visible references and bounds it by the first and last visible
table in that run. Earlier visible consumers with the same length operand
exempt tables already introduced. It assumes each remaining interior
table is introduced in increasing order somewhere in the cohort. All
existing unsolved fields enter as full candidate sets. Dynamic programming
counts every possible ordered path and retains only edges on a complete path.

| Length descriptor | Consecutive visitors | Required ranks | Feasible assignments | Forced in scope |
|---|---:|---:|---:|---:|
| `0x6473ff8` | 134 | 134 | 4,299,816,960 | 2 |
| `0x648e1f0` | 16 | 15 | 1 | 3 |
| `0x648f680` | 32 | 33 | 1,024 | 0 |

Reversing the required ranks leaves no path. Permitting a single rank to
be optional can reopen each of the five predictions. Order alone therefore
depends on complete introduction of the bounded interval. At fixed cohort
bounds, hiding each disjoint visible operand in turn and allowing every
same-layout alternative from its cohort yields 140 correct unique choices,
125 abstentions and 19 layout-only singletons. The 20-byte subset has ten
unique hits and 34 abstentions. These are sensitivity checks with fixed
bounds, not independent randomized samples. After applying all 25 choices,
12,960 map paths survive for the other fields.

## Field identities and their limits

[writers.py](writers.py) verifies both `0x2b7f5b0` and `0x54423c0`
receiver projections, the parent LEAs, field offsets, named MessagePack
writer keys, call edges and disjoint control paths. Locus uses a projected
array of references. Its field correspondence uses the name order and
separate writer offsets rather than equating its two physical layouts.

| Observed source of a choice | Descriptor and role | Fields |
|---|---|---|
| First use and disjoint map roles | `0x6476df0` signer, `0x6477bd8` address | retired_signers, vlt |
| First use | `0x648e498`, `0x648e538`, `0x648e560` | broadcasters, qus, allowed_validators |
| Same signer role | `0x6476df0` | jail_until, also used for signer_to_last_manual_unjail_time |
| Same validator role | `0x6476f08` | validator_to_staged_rewards, validator_to_profile, validator_to_state, dvs, vpv |
| Same user role | `0x6476bc0` | user_states, uta, uaR, ldb |
| Both key writer calls | `0x648f900` | address_to_nonce_set, agent_to_user key |
| Both user writer calls | `0x648f6f8` | agent_to_user value, user_to_main_agent, user_to_extra_agents, user_to_pending_agent_removals, user_to_sub_accounts, pgp, ust, uac |

The exterior `sub_account_to_master` visitor uses a single user table twice.
Its serializer calls the same pair `0x531fe80 / 0x5320910` at both
positions. `agent_to_user` uses `0x53231c0 / 0x5324830` first in the
two paths and the user pair second, at the same call offsets. The two
possible list descriptors have distinct immediate visitor and constructor
identities. They align with that exterior user and with the address pair
independently seen on the main and extra agent paths. All four serializers
are distinct 357-byte functions with one normalized body. The discriminant
is the physical call relation.

For maps, the same writer helper can handle a signer, user or validator.
The user and signer candidate tables even have identical methods. The
role inference uses the outer user and inner validator maps in delegations,
the validator-to-stake map, a retired signer's validator member, a signer
vote tracker, and the sibling `user_to_n_delayed_actions` map. The staking
visitor visibly reuses one descriptor in the two consecutive time fields.
The named interpretations of [dvs](../RE-008-alt-bridge-records/README.md),
[vpv and uta](../RE-004-i3908-exchange-misc-decoder-115/README.md)
and [uaR](../RE-008-fam-a-order-decoders/README.md) draw on prior
#115 decoder evidence. The first two use the validator hypothesis, even
though a common 20-byte user representation suffices on the wire. The
success of these ten role-based predictions supports the assignments for
these inputs. It leaves open the exact source-level nominal types, the
target's complete linker order and role transfer to unrelated callers.

## Controls and replay

[verification.log](verification.log) records rejection of all 82 competing
descriptors, all 800 changed operand bits, 20,272 individual byte flips
outside remaining masks, 24 shortened mask lists, 25 shifted destinations
and 24 mutations each of CFA, CIE and LSDA. [controls.log](controls.log)
keeps the losses from alternative roles. A uniform user assignment hits
4 of 12 map operands. Only one of the 24 permutations gives 12 hits.
Reversing the paired list writer assignment misses all ten.
The post-comparison tests never feed the forecast.

From the repository root, using Python 3.12.14, capstone 5.0.7 and
pyelftools 0.33 for the recorded comparison, run

~~~sh
p=research/work-items/RE-009-i3910-wavetype43
bash "$p/replay.sh"
~~~

The optional first argument is a previously saved proposal to compare.
To emit a private proposal and separately repeat the two compiler builds
on Linux x86-64 with rustc 1.95.0 and pyelftools 0.33, run

~~~sh
scratch=$(mktemp -d)
python3 -B "$p/verify.py" --proposal "$scratch/replacements.json"
bash "$p/replay.sh" "$scratch/replacements.json"
nice -n 17 taskset -c 6 bash "$p/build.sh" "$scratch/rebuild"
~~~

The compiler test runs offline with a single CPU and compares both
`order.json` results byte-for-byte against the packet. The CPU index
can be changed to an available core. The proposal preserves every prior
candidate and emits no data rows.
