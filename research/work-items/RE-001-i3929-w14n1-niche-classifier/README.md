# RE-001 #3929 w14n1: recover an unregistered niche classifier

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base/reference: `d5b5674f36e497e62eba497860bcba06577a1536`, available `refs/remotes/coordinator/w14` when the clean checkout was branched.
- Component: foundation, bounded anonymous compiler-generated classifier recovery. Original crate/type attribution is unresolved; this is not an assertion of first-party component ownership.
- Files: only this new packet. No test, implementation, registry, generated file, or existing evidence changes.
- Status: static instruction semantics recovered; source type and caller meaning unknown. No acceptance gate requested.

## Reported blocker and fallback

The coordinator reported a failure at `7d372a5f08` in
`tests/test_audit_i3929_harness_same_extent_census_115.py`. On the available
coordinator ref, the requested command passes all six tests, including named
peer evidence, source/relocation corruption, staged coverage, and original
census verification. `regression.log` retains the full result: 1482 windows,
370491 bytes, 1014 relocation-qualified, and three superseded same-extent
windows. No historical Git objects were accessed to explain the old failure;
its exact historical cause remains unresolved. No expected values were changed
and no checks were skipped. This activates the user's explicit function-recovery
fallback, rather than claiming a regression fix.

## New recovery and original evidence

ELF VA `[0x3ef37b0, 0x3ef37c3)` is a complete 19-byte function. Its exact
bytes, SHA-256, file offset, FDE section offset, and every decoded instruction
are retained in `findings.json`. The original `.eh_frame_hdr` entry is unique;
it points to the actual FDE at VA `0xe726b0`, which independently gives that
start and length. The replay reads the target directly, not `work/index`.

The recovered behavior is **AL = 1 if the 64-bit word at RSI is
0x8000000000000000; otherwise AL = 4 if the word at RSI+16 is zero; otherwise
AL = 3**. The niche branch does not read RSI+16. In detail:

- `mov al,1; xor ecx,ecx; cmp rcx,[rsi]` computes flags for `0 - word`.
  Signed overflow occurs only for the minimum signed 64-bit value.
- `jo 0x3ef37c2` lands exactly on the final return instruction.
- Otherwise `xor eax,eax; cmp qword ptr [rsi+16],1; adc al,3` returns
  4 for an unsigned word less than 1 (zero), and 3 otherwise.
- There are no calls, stores, or other branch targets. RDI is unused.
  Only AL is defined uniformly: the early return preserves incoming upper
  RAX bits. Do not infer a full-width return contract.

Three `R_X86_64_RELATIVE` data entries refer to this exact function. Their
slot VAs are retained and re-read from `.rela.dyn`. These are data references,
not proof of call-site types, a vtable interpretation, or execution frequency.

## Overlap review and distinct contribution

The current materialized byte registry (including shards) contains no window
intersecting the recovered extent. Replay checks this afresh without pinning
a changing registry hash. It rejects exact and partial overlapping ownership,
while allowing adjacent intervals. This packet does not register any window.

Existing `RE-001-node115-fde-residual-ledger-s3/residual.tsv` lists the extent
at unwind index 71489. Existing
`RE-001-node115-residual-twin-classes/twin-classes.json` groups its 19 bytes
with `0x14ceac0`, `0x430a2b0`, and `0x4671640`. Those inventory observations
are prior evidence, not new recovery credit. The new contribution is the
complete low-byte semantics, branch/read conditions, return-width limitation,
independent FDE check, data references, and boundary/corruption replay for this
one function. No ownership or semantic claim is made for the twins.

## Reproduce and controls

Run from the repository root, with no arguments:

```
python3 -B research/work-items/RE-001-i3929-w14n1-niche-classifier/replay.py
python3 -B tools/run_tests.py tests --only test_audit_i3929_harness_same_extent_census_115.py
make doctor
make verify
git diff --check
```

Environment: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33;
GNU binutils 2.42 available. Static analysis only. The replay reads the
unique unwind-header entry then parses just its FDE with pyelftools; no
whole-image decompilation, captured execution, networking, or services.

`findings.json` was serialized from the replay's directly observed report,
then independently replayed. It is a focused evidence record, not a source
implementation. `replay.log` retains the full replay output. Thirty explicit
boundary combinations include zero, one, signed limits, and the unsigned
maximum. The recovered expression is checked against subtraction overflow
and comparison carry calculations. The replay rejects target identity
corruption, each of 19 individually flipped function bytes, and three
ownership overlap mutations (23 rejected controls). No normalization masks.
All evidence files except the manifest itself are listed in MANIFEST.sha256.

## Results and limitations

`doctor.log` reports static analysis ready, but exact rebuild not ready;
missing rebuild evidence and unavailable optional tools are preserved.
`verify-before.log` retains successful input/import/packet verification.
Final `make verify` also passes: 10842 packet manifests and 79517 entries
checked before adding its captured log (`verify-after.log`). The packet manifest
was regenerated and rechecked after retaining that log. `git diff --check`
passes. The focused six-test regression passes. Full-suite validation is delegated
to the coordinator by the user and was not run here.

This recovers one function's static behavior only. No Rust implementation,
compiled comparison, source symbol, type layout beyond the observed two
reads, caller ABI, helper closure, or integrated node equivalence is claimed.
The classifier resembles a niche-encoded container/enum discriminator;
that interpretation and its allocation to foundation remain provisional.
No milestone or full-scope gate changes. Next question: resolve the three
data references to establish the original dispatch/type contract.
