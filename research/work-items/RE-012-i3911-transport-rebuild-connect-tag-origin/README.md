# RE-012 #3911: connect result tag provenance

Component: transport. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Parent: `c1575fdacf295551310cec3a4e99ea5ea5a0d05d`.
Status: static observations and conditional domain proof; no identity credit.

## Question and finding

The earlier connect-dispatch-abi packet left the successful connector tag's
producer unknown. The constructor does **not** manufacture a fresh enum tag:
it preserves the first word of the socket. That word comes from the runtime
handle, whose complete normal-return CFG yields exactly 0 or 1. This explains
why two successful tags reach the caller's `cmp r14d,2; jae` guard.

The chain is now tied to actual target instructions and dynamic relocations:

- Caller `0x5ab2a85` passes output at stack +0xb0 to `0x5ab3b90`, then loads
  the first word into R14 for the Pending comparison against 3.
- Connector call `0x5ab3f4e` uses slot `0x64e0848`. Its RELATIVE relocation
  binds it to `0x5cf2b50`. The latter's sole RET is reached with RAX 0 or 1,
  through explicit 32-bit definitions, even when branch conditions are unknown.
- `0x5ab3f54` forwards RAX in RCX to `0x5cf24b0`. This helper saves RCX to
  stack +0, copies it to output on success, or writes the full word 2 on error.
  It does not truncate or sanitize a supplied handle tag.
- Connector saves that socket word at frame +0x90, reloads it at
  `0x5ab403b`, and carries it through stack +0x40 and +0x10 to the constructor.
- Slot `0x64e7540` binds to constructor `0x4784d00`. Its first 16-byte
  input copy preserves the entire first word. `0x5ab41ca` reloads that word,
  and `0x5ab41fa` writes it to the connector's caller-provided result.
- Connector error exits explicitly set R12D to 2; the Pending exit writes
  the full output word 3 at `0x5ab4248`.

Thus the **normal, valid-state** producer chain supplies successful 0/1,
error 2 and Pending 3. Values above 3 in the earlier branch comparison are
counterfactual controls, not demonstrated runtime outcomes. This closes the
specific tag-origin dependency; it does not establish arbitrary-memory or
invalid-coroutine-state behavior.

## Evidence and replay

From repository root:

```sh
python3 -B research/work-items/RE-012-i3911-transport-rebuild-connect-tag-origin/replay.py
```

No arguments are needed and normal replay writes no tracked files. It verifies
the full artifact digest, independently decodes actual FDEs for all five
functions, and compares regenerated compact records with observations.json.
Coordinates are ELF VAs; input bytes are read using ELF section mappings.
The recorded FDEs are `[0x5ab2680,0x5ab2e59)`,
`[0x5ab3b90,0x5ab4386)`, `[0x4784d00,0x4784e17)`,
`[0x5cf24b0,0x5cf2579)` and `[0x5cf2b50,0x5cf2c34)`.
Full-body hashes are retained, but raw instruction output is limited to the
21 provenance chains. Two actual relocation records bind indirect calls.

The handle analysis visits both sides of every conditional branch, kills RAX
at calls and other writes, and requires every RET to have known tag 0 or 1.
It follows ordinary direct CFG edges, not LSDA edges. It even permits opaque
calls to return; it does not depend on identifying panic calls as noreturn.
The other chains are exact operand/dataflow observations, not whole-function
abstract interpretation. Their intervening payload/helper behavior remains
subject to the assumptions below.

Twenty-one instruction corruptions and one invalid handle-return constant
are rejected **after bypassing the artifact hash check**. Fourteen scalar
composition controls include tags 0,1,2,3,4,0xffffffff and 0x100000001, with
registration success/error. High words survive success: the proof needs the
upstream domain and cannot substitute a low-bit mask. Every selected chain
starts on a fully decoded instruction boundary and stays inside its FDE.
The controls are static checks, not captured runtime fixtures.

## Assumptions and remaining gaps

The producer argument assumes SysV register preservation, nonaliasing valid
stack/output buffers, ordinary helper contracts, and valid persisted coroutine
state across suspension. The saved socket word is not independently protected
against arbitrary writes. This packet does not prove all future-state ingress,
unwind behavior, helper side effects, error-object vtables or memory safety.
The complete handle CFG is checked; a complete interprocedural connector CFG
and persistence invariant remain open. The constructor's payload helpers and
allocator/TLS behavior are not reconstructed here.

No new Rust implementation or compiler comparison is claimed. Fresh compilation
of the existing connect driver was attempted offline with Rust 1.95.0 and two
jobs, and failed with exit 101: `no matching package named tokio found` in the
local crates.io index. No downloads or dependency substitutions were made.
The 2,009-versus-2,066-byte connect mismatch remains. Both connect and write
remain extent mismatches in the reviewed registry. No masks or byte patches
are used; no gate, registry, existing implementation or prior evidence changes.

`make doctor verify` passed. Focused replay and manifest verification results
are retained in verification.txt. Baseline/full-suite/catalogue work belongs
to the coordinator. Inventory and literal analysis were not changed or used;
`make reproduce` is not applicable. The initial fetch succeeded at origin/main `42a0081a4`; overlap checks
against that tree found no change to src/net-utils or packet with this name.
The final bounded `timeout 45 git fetch origin main` returned 124 with no
output, so freshness beyond that fetched revision is not established. Next: prove the saved socket-word
invariant across resume edges, or resolve the tag-2 object's vtable producer.
