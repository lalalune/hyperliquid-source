# RE-010 #3924 · SpotDeploy token specification check

Component `action-dispatch`. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `0c6e1315a4ef5daa1a3690e1bae905d146277a19`.
Static question: do all three SpotDeploy paths check the name before rejecting
invalid decimal counts, and can one Rust body reproduce their two callees?

## Evidence

ELF virtual addresses, half-open FDE ranges. The [scope inventory](../RE-010-node115-action-dispatch-scope/scope.tsv)
identifies these private callees of SpotDeploy. The verifier decodes each
complete caller and checks the selected call, result test and two success
loads. Both upper callers use the same function.

| Parent | Call | Callee |
|---|---|---|
| Central 0x2948700 | 0x2948828 | 0x25d5bb0..0x25d5d24 |
| Recording 0x5439240 | 0x54393d1 | 0x50bb890..0x50bba04 |
| Timed 0x5439d70 | 0x5439f01 | 0x50bb890..0x50bba04 |

Both bodies load bytes +24 and +25 from the owned argument before the
indirect call at +0x21. A result other than 0x1a2 goes to +0x5a, forwarding
the error. Only success reaches +0x33. The unsigned SETA and SETAE tests
reject byte 24 greater than byte 25 or byte 25 at least 11. Tag 0xee
carries the 41-byte literal `must have szDecimals <= weiDecimals <= 10`.
This identifies the decimal fields. Equality including (10,10) passes.
At +0x12e the 32-byte value moves to result +8 with tag 0x1a2. A failure
releases a nonempty allocation. The cleanup landing at +0x155 does the
same before resuming unwinding.

## Comparison

[spec.rs](spec.rs) independently models the owned string and decimal fields.
The name check is an unresolved Rust ABI call. The enum models size, alignment,
two errors and the success niche. These are layout inferences. The production
name policy, full enum and original source spellings remain open.

Two fresh rustc objects agree on text, RELA and unwind records. Both targets
have 352/372 bytes raw equal and 352/352 equal outside these four-byte
fields (addend -4). The single unplaced section in [bodies.bin](bodies.bin)
is reused at offset zero for both comparisons. There are two target extents,
744 bytes, 704 raw equal, zero fully raw-equal functions. No branch masks,
code reordering or target-derived placements.

| Field offset | RELA type | Verified reference |
|---|---|---|
| 0x23 | GOTPCREL | 0x64e4e58 resolves to 0x4308890, 543-byte FDE with length load and tag 0xfb |
| 0x4f | PC32 | 0x7bc5fe and the complete object literal |
| 0x128, 0x168 | GOTPCREL | 0x64df4a0 resolves to 0x635de30, 165-byte FDE, compiler role _rjem_sdallocx |
| 0x170 | PLT32 | 0x63f0a50 jumps through 0x64ee178, JUMP_SLOT for _Unwind_Resume |

The CIE, CFA program, personality and LSDA agree under
`unwind_compare_115`'s pointer normalization. Site [28,39) targets 341,
followed by [39,372) without a landing. The [census](census.json) keeps
both raw captures, body hashes, frame data, bindings, field records and
negative bodies. Removing `--combiner-global-alias-analysis` changes 50
non-field bytes per function in [0xe2,0x118). The control starts the
trailing error copy with the final qword. The matching build starts with
four vector loads. This option suffices here. Original build flags are
unknown.

## Reproduce

From the repository root on Linux with the locked dependencies cached,
Python 3, pyelftools and Capstone. [Offline log](offline.log) records versions
and metrics. The verifier builds the existing
[ad_val_ref harness](../RE-010-node115-action-dispatch-logic-byte-matches/harness/)
with `cargo +1.95.0 build --release --offline --locked -j4 -p ad_val_ref --target-dir "$ROOT/work/token-spec-deps"`
from the harness directory, where ROOT is the absolute repository root.
Only its tikv-jemallocator 0.6.0 rlib is supplied to the probe. Exact rustc
arguments and temporary directory setup are in [census.py](census.py).
The two production objects are never run. Only independently authored
tests execute, using a name-check double and the test allocator.

```sh
p=research/work-items/RE-010-node115-spot-token-spec
mkdir -p work
python3 -B "$p/census.py" > work/spec.log
cmp "$p/offline.log" work/spec.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition=2021 --test "$p/spec.rs" -o work/i27-spec-tests
work/i27-spec-tests
```

Three tests cover layout, name-error priority and all 65,536 decimal pairs.
The verifier rejects 377 and 379 mutations including every target byte,
caller displacements and success tags, literal, CFA and LSDA. These checks
cover the two functions only. No caller, helper body, vtable, data or
linked-image credit and no gate change. Next compare the name validator
at 0x4308890, particularly the last-character rule.
