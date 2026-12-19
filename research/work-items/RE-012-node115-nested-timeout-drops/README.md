# RE-012 #3927 | Which deadline owns the operation during cancellation?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Node-runtime, base `d99a5fc8e474a57fbc68cb2dc0cdafddb91f3b00`.
Static ELF VAs and exclusive FDE ends throughout. The scope is nine
private callees in set C of the [function inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv).
The [transport review](../RE-012-node115-transport-function-inventory/README.md)
also assigns the two callees of 0x5a6a640 here. Ownership remains inferred.

## Evidence

Each row binds a separate set of direct calls. Read each of the three
wrapper columns down to see three placements of the same compiler section.
The rightmost two columns give their direct cleanup destinations.

| Poll | Inner 68 B | Middle 97 B | Outer 104 B | Timeout 124 B | Operation |
| --- | --- | --- | --- | --- | --- |
| 0x2ae0100 | 0x2aacbf0 | 0x2aac9d0 | 0x2ac95b0 | 0x2aa3f90 | 0x2a9d0a0 |
| 0x2cb1eb0 | 0x2c944c0 | 0x2c94450 | 0x2cac380 | 0x2c8f3f0 | 0x2c8a330 |
| 0x5a6a640 | 0x5a48950 | 0x5a48720 | 0x5a5cdc0 | 0x5a44990 | 0x5a41000 |

The polls store 2 at +0xd7a before the calls at 0x2ae08d3, 0x2cb251e
and 0x5a6b084. The middle drops follow at 0x2ae08e5, 0x2cb2530 and
0x5a6b096. Each poll also calls both helpers in its row directly.
Outer drop sites are 0x2adc931, 0x2ae0045 and 0x2ae12a5 for the first
row, 0x2cc7b9a and 0x2cc9683 for the second, and 0x5a84987 and
0x5a8931e for the third. [census.json](census.json) records preceding
instructions, call bytes, destinations and hashes for these eight caller
FDEs. The scan covers direct calls in these callers only.

Outer tag +0xd88 must equal 3 to descend into the middle at +0x38.
Middle tag +0xd48 relative to that frame chooses operation +0x10
on zero or inner +0x440 on 3. Inner tag +0x902 chooses operation
+0x30 on zero or timeout +0x468 on 3. Other states return. On return
or unwind from the timeout drop the inner flag at +0x901 is cleared.
Thus in outer coordinates the suspended timeout is at +0x8e0, its
operation at +0x950 and the flag at +0xd79. Neither the stored 2 nor
the completed state 1 causes another release.

## Implementation and comparison

[lib.rs](src/lib.rs) uses three async functions and the vendored Tokio
1.53.1 timeout. Work and copyable arguments are independent layout
models. The compiler emits the tests, moves, cleanup glue and unwind
paths. This tests a concrete Tokio interpretation of the earlier
[wave 9](../RE-012-i3927-node-runtime-first-party-logic-wave9/) payload
and extends the [client deadline](../RE-012-node115-client-deadlines/)
comparison. No poll behavior or original argument types are inferred
from matching drops.

Two separate builds agree. The nine full wrapper FDEs have 678/807
raw-equal bytes, 675/675 fixed bytes and 33 PLT32 fields. All nine
are relocation-qualified. Including twelve already registered helper
FDEs gives 1,634/2,004 raw and 1,596/1,596 fixed bytes across 21
distinct starts. Only the nine wrappers enter the node-runtime shard.
The 668 distinct object bytes reside once in [bodies.bin](bodies.bin).
Each mask is one four-byte ELF RELA field with addend -4. The 102
PLT32 or GOTPCREL fields are checked by role, symbol, offset and decoded
target. Placement uses observed destinations. All 2,004 bytes agree
after placement. Decoded CFI agrees and 420 object LSDA bytes match
at the corresponding target addresses. Full CIE and linker identity
remain open.

Timeout drops Work first at +0x70. Its unwind path calls Sleep at
0x2a9e950, 0x2c8b730 or 0x5a423a0. Both paths use optional timer
0x2abc7e0, 0x2ca0790 or 0x5a52490, with scheduler handle cleanup
0x2ab7550, 0x2c9bdc0 or 0x5a4f0e0. The two Arc slow slots
0x64dfdc8 and 0x64dfdb8, TimerEntry slot 0x64dfe40 and cleanup
panic slot 0x64df4c0 resolve to 0x5ce8da0, 0x5ce86d0, 0x5ceafd0
and 0x1680cab. These callees, the _Unwind_Resume PLT destination
0x63f0a50 and the dynamic waker call through table+0x18 remain
outside the comparison.

The verifier rejects swapped group destinations for every wrapper,
single low-bit changes at every object byte, displaced targets and
both one-byte extent changes. The local feature retains a named timeout
across an intervening use of hi. This gives 72/101/108 bytes with
two-byte flag clears. An exploratory non-Tokio pair of non-unwinding
Arc payloads produced only 101 bytes for the timeout analogue.
The opaque Work drop is 129 bytes against 455/711/455. Its unequal
extents and the local control bytes are retained without alignment
or credit. No component gate changes. Next resolve why 0x2c8a330
has 256 additional bytes compared with 0x2a9d0a0 and 0x5a41000.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
[build.sh](build.sh) uses locked offline release builds, overflow checks
and one codegen unit for the probe. No target or probe execution.
[offline.log](offline.log) records hashes and counts.

```sh
p=research/work-items/RE-012-node115-nested-timeout-drops
bash "$p/build.sh" work/da83
bash "$p/build.sh" work/db83
for opt in '' -O; do
  python3 -B $opt "$p/census.py" work/da83 work/db83 >work/replay83
  cmp "$p/offline.log" work/replay83
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_node_runtime_function_inventory_115.py tests/test_register_census_delta.py
```

To regenerate the evidence add `--write` to the census invocation.
Registration uses `python3 -B "$p/register.py"` then `make catalogue`.
