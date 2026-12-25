# RE-009 · #3910 · Five checkpoint field visitors

The five ABCI-owned Storage dependencies below match **1,206 of 1,206 bytes without masks** after placing all 21 descriptor references and five group calls. The preceding [rayvisit42](../RE-009-i3910-rayvisit42/) records matched 1,146 bytes and left 15 PC32 fields unresolved. The denominator is unchanged.

This is a static comparison against Linux x86-64 node #115, artifact `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Each extent is the full independently compiled STT_FUNC and matching target FDE. The five unwind comparisons include range, CFA program, CIE, personality, LSDA and types using the repository comparator. All addresses are ELF virtual addresses. Offsets below point at the first byte of the four-byte displacement.

| Visitor | Bytes before → after | Former residual offset → descriptor |
| --- | ---: | --- |
| GasAuction `0x3d1ebc0` | 275 → 287 | `+2b → 6476f58`, `+3c → 64787a0`, `+51 → 6474020` |
| ActionDelayer `0x3d26420` | 267 → 287 | `+12 → 6478d18`, `+27 → 6478908`, `+3c → 6478d40`, `+51 → 6473ff8`, `+74 → 64742b8` |
| PriorityTracker `0x3d29410` | 247 → 251 | `+6f → 6476f58` |
| ScheduledCancel `0x3d38b00` | 93 → 101 | `+13 → 64787f8`, `+24 → 6473ff8` |
| PriorityRateDelayParams `0x3d39030` | 264 → 280 | `+16 → 64788e0`, `+39 → 64742b8`, `+4a → 6478ca0`, `+5f → 6474380` |

## Forecast boundary

[forecast.py](forecast.py) fills the complete ten residual bodies in rayvisit42 with zeroes before reference searches, then repeats with `0xcc`. Both results must match exactly. The five other residual bodies supply no witnesses and receive no records here. The previous 41-row experiment also withheld the now-resolved EVM and Locus misc routines. They serve here as disjoint observations directly from the redacted ELF. All held FDE reads are rejected. The capture still supplies FDE boundaries, incoming descriptors and compiler layouts.

This is a follow-up to published observations. The visitor labels, offsets and earlier failed guesses were already known. Historical compact-state work describes some outgoing methods, and earlier raylink42 work used the auction as an exterior witness. This experiment uses none of those outgoing observations or raylink42 results as placement inputs. It tests whether separate functions and the shared object model suffice with the bodies absent. It does not establish historical blindness. [FROZEN.sha256](FROZEN.sha256) pins the pre-comparison source and [forecast](forecast.json) with SHA-256 `71b455a142e69fc4149b27d5d47e2956bb63024cb51dc09e0efdce767b018cda`. [initial.log](initial.log) records the first comparison. All five passed on that forecast.

The [Rust fixture](types.rs) uses the repository's [group iteration](../RE-002-node115-elf-root-groups/groups.rs) and [visitor harness](../RE-002-node115-elf-root-visitors/visitors.rs). It compiles seven exterior roles and five withheld roles together with rustc 1.95.0. A type has one emitted descriptor section across the object. [extract.py](extract.py) checks both method relocations and the ID passed by each method, the actual descriptor size and alignment and the compiler's empty PC32 or PLT32 sites. The IDs only identify equivalence classes within the fixture. The methods are stand-ins. Addresses are assigned from the exterior checks below. Group destinations use rayvisit42's disjoint arity rule. The final signed displacement is destination minus field address minus four. This is explicit relocation of real compiler sections. It does not reconstruct a complete node link.

## Independent checks

The native observations below are checked by [evidence.py](evidence.py). The [forecast](forecast.json) records the read index digest, calls, writer displacements, launcher edges, method pairs, rejected map candidates and assigned addresses.

* The two exchange launchers `0x2b7f5b0` and `0x54423c0` agree on the relevant visitor relationships. Each reaches the cancel and EVM values through distinct user maps. Both user-key descriptors have the same size, alignment and two methods. The rechecked four-entry priority series reaches the nested rates directly. The auction route goes through `0x4514870`, `0x41f7c30`, `0x3d67eb0` and `0x41d64e0`.
* The exterior layouts for EMA `0x3d2afa0`, EVM `0x3d27bd0`, delayed ID `0x3d27930`, PerpMeta `0x3d1c950` and Locus misc `0x3d24cb0` agree over their complete functions and unwind records after reading their own relocations. EVM and delayed ID distinguish two qword roles with identical method pairs. Their JSON readers call both `0x3ef2dc0` and `0x3ef3110`. The count role common to EMA, cancel and delayer uses the latter. The cancel and EMA readers share `0x45173d0` for an optional clock and that helper reaches `0x3fd2100`. The EMA visitor separates two plain doubles from a duration, an optional timestamp and a sample count.
* The [auction reader](../RE-002-node115-elf-json-struct-readers/src/second.rs) at `0x4111ac0` and [tracker reader](../RE-010-node115-priority-tracker-json/) at `0x40f0560` share quantity helper `0x434eb30`. The optional quantity reader `0x4515ab0` also reaches it. The CStaking reader `0x4004910` reaches the same pair through `0x3ef45b0` and two separate adapters. Its exterior visitor `0x3d26c30` supplies the quantity and optional-quantity descriptors. The option payload has exactly the quantity's method pair. [PerpMeta's collateral token](../RE-009-node115-clearinghouse-perpmeta-root/) at receiver +88 supplies the token role. Writer `0x5a015b0` confirms the auction offsets. The bucket and nonzero scalar repeat the earlier disjoint pair check.
* For the [delayer](../RE-005-node115-action-delayer-json/), 18 distinct 32-byte receiver descriptors have drop calls also present in `0x4030810`. The Locus misc user-count map is reused. Its writer path `0x5677a50 → 0x5679bf0 → 0x528b320` shares the middle collection writer with `0x4d74f40`. Requiring its constructor, a matching cleanup edge, a compatible key and value, and no exterior table reference leaves the two new tables. The three ring strides are 40, 32 and 32 bytes. Both spans stage values at +16, +24 and +20 respectively. The first value visits a vector with a 328-byte element whose delayed-ID field returns to the exterior ID witness. The other two values share the count and clock roles with the scalar anchors. This accounts for the reused middle descriptor missing from a simple contiguous prediction.
* [Writer `0x3d35550`](../RE-009-i3923-abci-priority-tracker-field/) separates tracker fields and the six rates inputs. The reader `0x40fb430` reaches the double, optional-double and flag readers. The optional payload in the exterior Exchange misc visitor `0x3d25f00` shares both methods with EMA's duration. The raw double and duration both ultimately append binary64. Their different descriptor addresses also recur across the independent EMA and Locus misc observations.

Only the staging prefixes through the final descriptor loads are used for Exchange misc (334 bytes) and CStaking (732 bytes). Both stop before the first output enum check. The compiler models have lengths 927 and 1,791 against 939 and 1,728. Their loop tails differ. [trials.log](trials.log) preserves the earlier outlined and inlined attempts, including an incorrect assumption that staking offsets +728 and +752 shared a descriptor. The independent staking user actually reuses +728 at +784. [loops.log](loops.log) records eight loop and payload variants. Even the indexed misc variant with the right length differs at byte 13. None of those two functions is proposed for coverage.

## Verification and limits

[comparison.json](comparison.json) preserves the prior twelve wrong predictions and all fifteen previous residuals, including three earlier predictions that had been left unresolved despite matching. It checks the preceding [records](previous.json) and original compiler bytes before measuring [placed.bin](placed.bin) with unchanged `byte_progress.compare` and an empty relocation list. The five shifted Rust layouts, 130 other descriptor placements with identical metadata and 107 same-layout role substitutions were all rejected. These two substitution sets can overlap. The verifier also rejects one changed bit at each of the 1,206 byte positions and every bit of the 60 restored bytes. Removing either orphan condition or interchanging optional and qword roles invalidates the corresponding preflight checks.

The type names, grouping and sharing of roles are inferences. Rust field order is modeled explicitly. A `NonZeroU32` niche stands in for the observed clock layout. Neither the original generic types nor the true CGU partition follows uniquely from these bytes. The helper destinations are checked without claiming helper, constructor, drop, vtable-data or whole-ELF equivalence. This adds no full Storage, replay or node milestone. Only the compiler and verifier ran. The captured node was parsed statically.

## Offline replay

Run from the repository root with Python, Capstone and rustc 1.95.0 already available on Linux x86-64. [linux.log](linux.log) records the one-core run on an existing Boat. The rebuild checks both earlier trials and two byte-identical builds of the final object. The optional last three commands reproduce the additional loop controls.

```sh
p=research/work-items/RE-009-i3910-visitfield43
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py"
tmp=$(mktemp -d)
bash "$p/replay.sh" "$tmp"
bash "$p/loops.sh" "$tmp/final"
python3 -B "$p/loops.py" "$tmp/final" > "$tmp/loops.log"
cmp "$tmp/loops.log" "$p/loops.log"
```
