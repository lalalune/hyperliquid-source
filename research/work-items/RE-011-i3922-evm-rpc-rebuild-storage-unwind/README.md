# RE-011 #3922: storage-key exception tables and stack recovery

Component: evm-rpc. Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference base: d8c5c8a31ed4ad535eeaea101e73c2d3cf2f1046.

## Result and scope

The previous storage-key Rust comparison left unwind metadata unmeasured.
This packet measures it and preserves a negative result: **106/106 mapped
instruction-start CFI states agree, and both protected call edges reach
corresponding cleanup blocks, but only 12/14 call-site dispositions agree.**
The two normal-path sized-deallocation calls have no target LSDA entry;
the compiler candidate has explicit entries with landing-pad zero.
Absent entries are not normalized to zero landing pads. This is not unwind
identity, a new raw-matched function, or whole-component correctness.

The previously authored MIT candidate, shim, compiler flags, fourteen RELA
records and instruction mapping are reused unchanged from
[the parent packet](../RE-011-i3922-evm-rpc-rebuild-storage-key/README.md).
No new crate or implementation change is needed to expose this missing proof.
The seed catalogue contains zero inferred seeds; the component catalogue
assigns the existing storage-key crate to evm-rpc. A fetch before publication
at origin/main 513803966 showed no intervening changes to the owned
storage-key/reward crates or this new packet. Earlier evidence stays unchanged.

## Reproduce

From the assigned repository on Linux, using installed Rust 1.95.0,
Capstone and pyelftools (exact versions and compiler identity in comparison.json):

    make doctor verify >work/worker44-doctor-verify.log 2>&1
    make reproduce >work/worker44-reproduce-resume.log 2>&1
    python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-storage-unwind/check.py --rebuild
    python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-storage-unwind/check.py

The first replay invokes the prior checker: two sequential, one-codegen-unit
ThinLTO compiler builds; complete body, relocation and CFG verification; six
body-corruption controls; and two authored Rust tests containing all 258 frozen
key vectors at eight prefix lengths plus layout checks. Build products stay
under work/worker44/replay-{a,b}. No captured code is executed or emulated.
Only the authored test executable runs. The linked probe is read statically.

The new checker authenticates the whole target, reads the exact target FDE,
selects the source FDE by its compiler symbol, and decodes the linked CFI.
It also requires the source linked body to equal the retained compiler object
outside its actual four-byte RELA fields. FDE, CIE and bounded LSDA bytes are
retained verbatim in comparison.json. Two builds must agree on all these
source metadata records. No CFI or LSDA bytes are masked. The prior explicit
instruction map is used only to compare semantic positions and landing pads.
--write refreshes only this packet's comparison.json; normal replay is read-only
apart from ignored build products. Assertions must remain enabled.

## Original observations

Addresses below are original ELF virtual addresses, ends exclusive.
The target is 0x3d47d20..0x3d47ebb (file offset 0x3d46d20), FDE
0x125b038, CIE 0x103d604, LSDA 0x304df8. The parent checker revalidates
the caller edge at 0x3d48716 and all 106 decoded body instructions.

Both LSDAs omit LPStart and the type table, use ULEB128 call-site entries,
and have action zero throughout. The source has five entries; the target four.
The retained raw table lengths, including headers, are 31 and 26 bytes.
The source's extra no-pad interval bridges code moved by the sign-branch
layout difference. Comparing call instructions, including their final byte
(the return-IP-minus-one position), yields:

| Target call | Target disposition | Source disposition after mapping |
| --- | --- | --- |
| 0x3d47e20, concat | cleanup 0x3d47e7a | same |
| 0x3d47e64, suffix allocation failure | cleanup 0x3d47e8f | same |
| 0x3d47e32, free owned prefix | absent entry | explicit zero landing pad |
| 0x3d47e42, free suffix | absent entry | explicit zero landing pad |
| Other ten calls | explicit zero landing pad | same |

The concat landing pad passes the two-Vec stack array to 0x3d54580,
then resumes unwinding. The suffix-failure landing pad conditionally frees
the already-owned prefix and resumes. The matched instruction map establishes
these register/stack transfers; it does not prove the callees' implementations.

CFI describes six pushes, a 72-byte local frame, CFA rsp+128, and saved
rbx/r12/r13/r14/r15/rbp at CFA-56/-48/-40/-32/-24/-16. The return address
is at CFA-8. The checker compares complete decoded register rules, including
the prologue, epilogue and restored cleanup-frame state, at every mapped
instruction start rather than comparing just the steady-state frame.

## Controls, assumptions and remaining gaps

Six independent metadata corruptions reject: landing pad, protected interval
start, action value, truncated LSDA, CFA size and saved-register offset.
They exercise the semantic comparison/parser without relying on the target's
whole-image digest to reject the mutation. The earlier body controls and
boundary vectors are also rerun by --rebuild.

make doctor verify, make reproduce, fresh --rebuild and read-only replay pass;
verification.txt retains concise original output. Full suite and catalogue
updates remain coordinator-owned. No gate or registry changes are requested.

Observed metadata correspondence does not prove personality-handler identity,
allocator/unwind implementation, exception propagation through helper callees,
or native execution. Whether the two absent-entry cases can be reached by
unwinding depends on the target deallocator's behavior and personality; that
is unresolved, not assumed equivalent. The compiler body remains 415 bytes
versus the target's 411. Runtime prefix provenance and integrated RPC behavior
also remain open. Next question: establish the deallocator's non-unwinding
contract and personality treatment before judging the two table differences.
