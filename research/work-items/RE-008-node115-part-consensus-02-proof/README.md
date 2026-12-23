# RE-008 #3926 · Tree cursor and checked weight decision

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2fb4473e1abffd86473887c9de4c109c40f8ffc5`. Independent MIT Rust
and offline analysis. All addresses are ELF virtual addresses.

## Question and scope

When can traversal reach a panic site even if the selected sum already failed?
Before this change src/node115-tree-next/lib.rs exposed only advance.
The std-only package has an input_only_driver.rs transcript adapter and
a frozen unit test using RE-014-tree-next-115/client_fixture.rs. Its
tests/adversarial.rs covers single iterator transitions.
tree_weight.rs is a standalone module imported by the integration test.
An initial addition to lib.rs failed make verify because RE-014 pins its
hash. The original library is restored and its public API unchanged. The
tree_weight_decision and tests/tree_weight.rs connect that arena iterator
to the generic arm of the caller. The foundation-quorum-fold packet already
recovers the arithmetic in node115-base. The catalogue already credits
the iterator, caller and unwrap helper. No new window, normalization mask,
compiler identity, gate or whole-node claim.

## Observations

offline.log records Capstone x86-64 bytes and complete FDE hashes. The
verifier reads actual .eh_frame records through the RE-014 ELF view and
checks local jump destinations across three bodies. No address seeds.
At 0x422e290 the call goes to 0x43516d0. The caller preserves RAX/RDX in
R14/RBX and copies 72 bytes onto its stack. Full-word tag 2 leaves for
the deque arm. The call at 0x422e363 reaches 0x37c4430. This iterator
tests remaining before testing the low tag dword. The generic loop adds
[rdx] and branches on carry at 0x422e3b4 before checking R14 at exhaustion.
The final unsigned double-width comparison is strict.

On a three-item fixture with remaining corrupted to four, status zero
and weights (root,left,right)=(2,3,4), the fourth call reaches the missing
parent site. With (MAX,1,0) and (0,MAX,1) the second and third additions
respectively exit false before a fourth call. (0,MAX,0) reaches the fourth
call. Tag 0x100000002 bypasses the deque and hits the tag site when nonempty.
Both iterator calls through 0x64df830 resolve by R_X86_64_RELATIVE to
0x1680c10. The helper forwards the location and loads the 43-byte unwrap
message. Parent and tag locations resolve to navigate.rs 534:47 and 161:36.

RE-014 reported 0x37c4621 unvisited. From the sole local predecessor
chain the original unsigned height in RDX must be nonzero at 0x37c4486,
divisible by eight at 0x37c448f and below eight at 0x37c461b. No u64
satisfies these predicates. This excludes normal entry reachability,
without crediting an executed instruction.

## Interpretation and limits

Option models the prior status and sum. On exhaustion status 1 accepts
exactly when twice total is below three times selected. The two panic
boundaries and deque dispatch are local diagnostic outcomes. No unwinding,
deque iteration, selected lookup, validator membership or original ABI is
implemented. Next work could bind prior lookup results to these inputs.

verify.py uses RE-014 native.py and tools/decimal_scaled_u64.py for static
instruction interpretation, starting at 0x422e2cf with the copied state
and prior result supplied. It substitutes a separate synthetic stack for
each iterator call, retains registers and cursor memory, and stops before
the epilogue, panic calls or deque body. Only weights and coordinates matter,
key bytes are synthetic and unused by the decision. Sparse nodes and
inconsistent counts are boundary probes. cases.tsv columns are tag,
remaining, status, selected, root, left, right and observed result.
The 57 rows are compared to fresh interpretation and consumed by Rust.
Private byte mutations invert SETB, carry branch and tag branch separately,
changing 21, 14 and 42 decisions. No captured executable ran.

## Evidence

Change types: non-ui
Test results: Linux AMD64, rustc 1.95.0, six tests passed per profile
including all 57 outcomes. See rust.log and offline.log. Replay from root
with Python 3.12.3 and Capstone 5.0.7. Initial recording used --record
on verify.py once. Default replay checks the frozen rows.

```sh
p=research/work-items/RE-008-node115-part-consensus-02-proof
s=src/node115-tree-next
make doctor
make verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --locked --offline -j 2 --manifest-path "$s/Cargo.toml" --target-dir work/c02/target
cargo +1.95.0 test --locked --offline -j 2 --manifest-path "$s/Cargo.toml" --target-dir work/c02/target --release
```
