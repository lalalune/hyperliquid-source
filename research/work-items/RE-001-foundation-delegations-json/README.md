# RE-001 #3906 · Delegations JSON user map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9cff7675d4. Which of the two maps in Delegations
uses the nested map reader at 0x2d6ea20?

## Evidence

ELF VAs. The parent FDE at 0x1efb210 references the descriptor
`user_to_delegationsstruct Delegations with 2 elements` at 0x5d39bd
and `validator_to_state` at 0x5d3582. Its missing and duplicate
field references and both pairs of calls are checked in
[census.py](census.py).

| Inferred field | Parent calls | Dispatcher and call | Visitor | Value |
|---|---|---|---|---|
| user_to_delegations | 0x1efb5fb, 0x1efb772 | 0x2d99a30 at 0x2d99c65 | 0x279d230 | 0x2d6ea20 |
| validator_to_state | 0x1efb65e, 0x1efbb94 | 0x2d85f70 at 0x2d861a5 | 0x27bf040 | 0x1dbdec0 |

Both use 0x285f6c0, which sets length 20 at 0x285f751 and calls
0x26fa2a0. The first visitor calls 0x2d6ea20, which in turn calls
0x27db110 and 0x27bb720. The second uses a separate value seed that
calls 0x1f6bc20. The first grows through slot 0x64e6748 to 0x43bbe90,
builds via 0x2da69a0 and passes the 13 bytes `duplicate key` at
0x5f7454 to 0x2e322d0.

## Implementation and controls

[rows.rs](rows.rs) models the outer key as an H160 newtype with a
consuming conversion and the value as an inner L1Map. Its two-field model follows the MIT
[sequence probe](../RE-001-node115-user-delegations-2813ce0/).
Both child readers at 0x1dd27b0 and 0x1dbcfb0 call 0x1f65760.
The compiled readers agree outside fields (858/960, 167/182 and
1,822/2,039 raw respectively). The two seed relocations reference
the same object record reader. Its two descriptor references match
the 33 bytes at 0x5d393f through 0x6421f58. Immediate comparisons
in the target spell locked_until and wei, with short keys t and w.
The Time and Wei types remain inferred. An earlier three-u64 control
emitted identical outer visitor bytes, so those alone cannot establish
the inner schema.

Disabling LLVM
constant hoisting at the final ThinLTO step keeps the high-bit sentinel
inside the loop. With the three-u64 control and default hoisting the six-unit trial produced 954 bytes.

Only [0x279d230, 0x279d61a) is registered. Two independent builds
agree across six objects. [bodies.bin](bodies.bin) holds the compiled
visitor unchanged. 915/1,002 bytes match raw and 910/910 outside 23
four-byte PC32, PLT32 and GOTPCREL displacements with addend -4.
The FDE instructions agree allowing trailing alignment NOPs and the
76 LSDA bytes agree. [census.json](census.json) preserves all raw
differences, operand destinations and helper comparisons. This is
the sole FDE matching the unmasked bytes. Swapping either cleanup
call, substituting the other value reader or switching builders
passes masking and fails binding. The verifier rejects all 8,016
single-bit changes, a one-byte shift and lengths 1,001 and 1,003.

The 794-byte validator control differs at 21 stack displacements.
The output pointer uses rsp+32 in the object and rsp+8 in the
target. The vector moves from +8 to +16. None of these differences
is masked. [offline.log](offline.log) retains the offsets.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, binutils, rustc 1.95.0.
From the repository root with fresh paths and cached locked dependencies.
Static analysis and compilation only. No probe or capture execution.

```sh
set -eu
d=research/work-items/RE-001-foundation-delegations-json
p=research/work-items/RE-001-node115-vote-tracker-map-28023d0
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
  taskset -c 0-4 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$p/Cargo.toml" --target-dir work/deps74
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/d74$i work/deps74 6; done
python3 -B "$d/census.py" work/d74a work/d74b >work/dreplay74.log
cmp "$d/offline.log" work/dreplay74.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x279d230 --stop-address=0x279d61a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x27bf040 --stop-address=0x27bf35a artifacts/node/115/hl-node
```

Append --write to the Python command to regenerate the census and body.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

No raw-equal body or helper credit. The 44-byte cleanup at 0x277a530
qualifies and the 44-byte cleanup at 0x2303500 has 26 unmasked
differences. The key reader (209 vs 206), inner map (2,312 vs 1,739),
peek_error (207 vs 102) and builder (571 vs 587) differ. The 845-byte tree cleanup at 0x2470ac0 differs at 14 unmasked bytes. The overflow
Location at 0x64229e8 has a different path and line (597 vs 570).
The remaining call graph, vtables, data, allocator, personality and
full linked identity remain open. No gate change.
