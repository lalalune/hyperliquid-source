# RE-007 #3916 · Reference oracle tracker severity and margin deviation

Risk · Linux x86-64 node #115 · SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

The independently compiled tracker at `0x433d930` matches **269/289 raw
bytes, all 269 bytes outside five four-byte RELA operands and all 289
bytes after placement**. The evaluator that calls it still has unequal
extents. Both comparisons cover complete FDEs. No milestone change.

## Evidence

[offline.log](offline.log) has complete disassemblies of both target functions,
the compiler outputs, caller and supporting instructions and controls.
[records.json](records.json) binds raw code, unwind records, relocations,
destinations, data and tool inputs. Addresses here are unrebased ELF VAs.

* `0x38bbbae` in `0x38bb870..0x38bbd6c` calls the evaluator at
  `0x366e7a0..0x366ebd1` (file `0x366d7a0..0x366dbd1`). AL = 2
  bypasses result processing. AL and DL are otherwise consumed separately.
  The direct call at `0x366eba7` enters `0x433d930..0x433da51`
  (file `0x433c930..0x433ca51`). Both FDEs decode through the final
  return with all local jumps landing on instructions.
* `0x433d961` and `0x433d969` call the [entry helpers](../RE-001-node115-l1map-oracle-entries/)
  at `0x3cc83c0` and `0x3f15c10` on a copy of the 16-byte key.
  The vacant path at `0x3f15c50` stages 10.0 and clears dwords at +8
  and +20. In the returned tracker, `0x433d975..0x433d996` writes
  a 12-byte start only when its first dword is zero and always writes
  a 12-byte last timestamp. The model uses `Option<Stamp>` with a
  nonzero first dword. The timestamp's internal encoding remains open.
* `0x433d99e` calls through slot `0x64e0fc0` whose RELATIVE addend
  is `0x162a290`. For negative seconds and a positive fraction the code
  adds one second and subtracts 1,000,000,000 nanoseconds. It converts
  each signed part to binary64, divides the fraction by 1e9, adds and
  clamps negative and infinite results to zero.
* `0x433d9f9..0x433da26` returns zero unless elapsed time is strictly
  greater than the limit. For tag one and flag two, full indices 125
  and 135 always return zero. These exemptions follow the timestamp
  writes and do not extend to 10125. The signed SETL at `0x433da35`
  tests against 10,000,000,000,001, combines with the presence bit and
  subtracts from two. A present value at or below 10,000,000,000,000
  therefore yields one, absence or a greater amount yields two.
  The inferred `Option<i64>` has no assigned monetary units. DL in
  the evaluator is 8 only for result two and active policy, otherwise 12.

The [earlier evaluator probe](../RE-007-risk-oracle-margin-deviation/)
identified the out-of-range fallback. This packet follows the actual
[error cleanup](../RE-005-node115-error-drop-glue/) for that case.
At `0x366e86e` the asset lookup compares the index modulo 10,000 to the
length. Failure stores tag 100 at +0 and the **original index** at +8,
then calls `0x36dae30`. The 156-entry table at `0x79b9c0` has signed
displacement `2af6f302` (little endian) at index 100 − 61. It lands at
`0x36dafea` on three pops and a return, with no payload cleanup.
Changing the selector to 104 instead lands at `0x36daf09`.

That failure keeps floor 0.05. A valid asset resolves its table through
`0x64e6dc0` to `0x3c43150` and uses the reciprocal of the first tier's
byte at +24, defaulting to 1/3 for empty storage. Zero gives positive
infinity if such a tier is admissible. Other key tags retain zero.
Mode zero uses the policy flag, mode one forces false and mode two exits.
The effective tolerance takes the larger of policy and floor, retaining
the floor for NaN policy. For two positive unsigned prices, a binary64
ratio of larger to smaller minus one strictly below the tolerance calls
`0x3ce7650` at `0x366eb77` and returns AL = 2. Equality, a missing
entry and either zero price enter the tracker.

## Implementation and comparison

[tracker.rs](tracker.rs), [books.rs](books.rs) and [evaluate.rs](evaluate.rs)
are Rust reconstructions, adapting the earlier MIT probe. The independently
compiled [update.bin](update.bin) is the complete relocatable symbol.
[predict in verify.py](verify.py) takes its bytes, real RELA rows, compiler
constants and only **two disjoint code regions** from #115. It obtains the
start address from the evaluator and the destinations from the
[duration sibling](../RE-007-risk-oracle-special-duration/) at `0x366f900`.
Placement is a reproducible cross-check of inferred call roles after
inspection of the target. No tracker bytes enter that calculation.

| Field | Source relocation | Sibling field | Resolved target |
| --- | --- | --- | --- |
| +50 | PLT32 | +0x211 | entry 0x3cc83c0 |
| +58 | PLT32 | +0x219 | default 0x3f15c10 |
| +112 | GOTPCREL | +0x249 | slot 0x64e0fc0 |
| +165 | PC32 | +0x281 | 1e9 at 0x458d50 |
| +185 | PC32 | +0x295 | +∞ at 0x459010 |

Each field starts at zero with addend −4. Writing destination + addend
− field VA yields [placed.bin](placed.bin), SHA-256
`267e58119dafad638ffbe9264731c13dd17fd7c2217edc1b4a8dfc8b42af58f5`.
The unmasked target comparison checks all 289 bytes. The 24-byte CIE
matches raw. The 76-byte FDE matches after setting its CIE distance and
initial PC from the target layout. Neither function has an LSDA.

The evaluator's [evaluate.bin](evaluate.bin) is **1,065 bytes vs 1,073**
(previously 1,016). Both sides have the same order of seven call roles
and seven numeric references. The same build reproduces the two existing
search bodies at `0x35bf030` and `0x4558710` raw (338 and 761 bytes).
Their CFI programs agree, with four extra trailing NOP bytes in the deque
object FDE. Neither shared helper receives additional credit. The evaluator
reserves 0xf8 vs 0x108 stack bytes, folds the first zero test into a memory
compare and inverts the active bit after the tracker call. Its CFI differs.
No masks or aligned-byte comparison are applied across unequal extents.

## Reproduce

From the repository root with the pinned ELF, a writable `work/` directory
and Linux x86-64 Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and
rustc 1.95.0 (LLVM 22.1.2), run

```sh
p=research/work-items/RE-007-risk-deviation-115
python3 -B "$p/verify.py" > work/deviation-replay.log
cmp "$p/offline.log" work/deviation-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script uses two fresh temporary directories, standalone rustc with
edition 2021, opt-level 3, overflow checks enabled, 256 codegen units,
local rlibs and the default Linux linker. Exact commands and hashes are
recorded. Both builds produce identical packet artifacts. Only local
Rust runs, using [fixtures.rs](fixtures.rs) doubles for external helpers.
The linked test bodies, slots, constants and call targets are checked.
Per build, 576 tracker cases and 768 evaluator cases cover signed extrema,
absent amounts, fresh and reused timestamps, adjacent time and price
boundaries, both storage variants, lookup failures, floating-point
rounding, NaN and infinity, returns and event order.

Six changed Rust builds fail these fixtures. Changing 0.05 to 0.01 leaves
the evaluator text unchanged, illustrating why the constant pool matters.
The verifier rejects each one-byte tracker mutation, shortening, extension,
changed reference fields, GOT and relocation metadata, corrupted compiler
constants, a damaged cleanup-table entry and six independent changes to
caller or sibling displacements.

## Results and limitations

Helper calls beyond the two search bodies are checked as edges and
target FDEs. Forwarders, local fixture storage and synthetic elapsed
results model their contracts. These tests establish no integrated helper
or node equivalence. The original Cargo graph, unused metadata argument,
field names, enum domains and live state validity remain open. No captured
execution, network activity or full-ELF comparison was performed. Next,
determine which Rust value lifetimes keep the request price in RSI across
both hit paths and invert the active flag before calling the tracker.
