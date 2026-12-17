# RE-001 #3906: clock thunk ownership through a lazy timestamp

Component: foundation. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial inspected baseline: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Precommit main checked: `55f8b548f8d71afa0c7d58ad8c2fdf5098bb1cd9`;
no intervening changes to the relevant foundation/clock/time evidence or
the three imported ELF reader modules.
Static observations and explicitly labelled interpretations; no captured execution.

## Missing proof resolved

The [UTC packet](../RE-001-node115-foundation-utc-time/README.md) left ownership
of the six-byte clock thunk `0x1567a40` unresolved. Its incoming RELATIVE slot
`0x64f00f0` is the **initial contents of a lazy value**, not a permanent GOT
clock function pointer. This packet connects both force sites, the selected
indirect callback, its clock call, the overwrite, and the later consumer.
The [configuration packet](../RE-001-node115-crit-msg-state-configure/README.md)
covered the enclosing configuration body but did not resolve this clock chain.
The seed catalogue contains no inferred address seeds. Searches of existing
packet READMEs and the byte-window registry found no prior treatment of
`0x1547310`, `0x1543fb0`, or `0x154d1c0`. Older UTC comparisons are context,
not new identity credit.

## Observations

All addresses below are ELF VAs; exclusive ends and file offsets are in
[observations.json](observations.json). [Selected original instructions](selected-disassembly.txt)
include the entire predicate and both callbacks, plus compact caller/Once slices.
Seven actual `.eh_frame` ranges are checked and decoded from their starts.
Large enclosing functions are context, not seven newly reconstructed functions.

1. Initially `.rela.dyn` relocates `0x64f00f0` to `0x1567a40`. The dword at
   `0x64f0100` is 3; the remaining union bytes are zero. Configuration
   `0x150ad00` tests this dword **before chain dispatch**, including the branch
   later identified as Local. Nonzero enters `0x150adf9`, which passes a
   pointer-to-pointer context for `0x64f00f0`, the state address `0x64f0100`,
   `esi=1`, and table `0x63fdb10` to slot `0x64df9f0 -> 0x5c87d50`.
2. The predicate `0x1547310..0x15474c1` first reads a fresh UTC timestamp via
   `0x64e0990 -> 0x1629690`, then tests the same lazy state. Its slow path at
   `0x1547484` constructs the equivalent context/table and forces it. The
   return edge `0x15474bc -> 0x1547331` then loads 8+4 bytes from the lazy
   value. These are timestamp data, not an indirect function call.
3. The Once helper saves context RDX and table RCX. At `0x5c87e44` it calls
   **table +0x20**, relocated at `0x63fdb30` to `0x1543fb0`. The adjacent
   +0x18 entry points to `0x154d1c0`, a separate same-shaped callback; choosing
   that entry merely because it is the first method pointer would be wrong.
   The actual method loads the context pointer, consumes its local Option
   (writes zero through that local pointer), rejects a null context, and
   rejects the poisoned-state byte `[rsi+4] == 1` before calling `[rbx]`.
4. With RBX bound to `0x64f00f0`, `call [rbx]` at `0x1543fd2` reaches
   `0x1567a40`; its tail jump reaches the existing UTC implementation.
   On normal return, the callback writes the result's last dword at `+8`,
   then its first qword at `+0`, **overwriting the initializer pointer**.
   The Once caller publishes its result state using `xchg [rbx],eax` at
   `0x5c87e4a`. This is the missing indirect clock caller, conditional on this
   initialization context, not a universal target for every `call [rbx]`.
5. The predicate loads binary64 **180.0** at `0x4597f8`, converts it through
   `0x15ed960`, and uses the established time-add/date-add slots
   `0x162a9a0` and `0x16290d0`. Its successful comparison is lexicographic:
   signed date, then unsigned seconds and nanoseconds. Equal tuples return
   false; smaller current time returns true. Invalid date/addition paths
   instead compare against the tuple addressed at `0x4679d0`.
6. Slot `0x64e0b50` refers to this predicate. Its only observed RIP-relative
   call is `0x150b40a` in critical-message body `0x150b310..0x150baaf`.
   BL zero bypasses it; otherwise a true result branches to the common
   return at `0x150b91b`. The predicate therefore suppresses this caller's
   remaining work on that path.

Interpretation: this is a lazily captured startup timestamp used for a
180-second grace predicate. The thunk's use is owned by this foundation
critical-message initialization/guard path. Exact original symbol/type names
are not recovered. The observed force-before-chain-dispatch ordering means
“Local skips later configuration” does not imply “Local skips clock initialization.”
A fresh clock read precedes a possible first initialization in the predicate;
there is no assumption that those two readings are equal or monotonic.

## Reproduce and controls

From the repository root, with Python 3.12.3, Capstone 5.0.7 and GNU binutils
2.42 (versions recorded with the original observations):

```sh
p=research/work-items/RE-001-i3906-foundation-ownership-lazy-clock
python3 "$p/check.py" --census
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--census` streams a complete GNU `.text` disassembly and checks the saved
RIP-relative references to the lazy union/state, callback table, and predicate
slot. It also checks direct call/jump references to the two callbacks, thunk,
and predicate. It does not recover arbitrary register-derived references.
The shorter replay rechecks authenticated input, FDEs, all body hashes, 18
instruction/dataflow anchors, relocation bindings, initial state, vtable
header, 180.0, and the Once location (`library/std/src/sync/once.rs:219:20`).
All exported slices start/end on Capstone instruction boundaries.

The 420 controls reject every one-bit change at each anchor byte below the
whole-image/body hash guards, interior starts and extended ends for every
recorded FDE, and substitution of the adjacent vtable method. This is evidence
integrity checking, not behavioral differential execution. The strict-equality
boundary is established by the actual `setl`/`setb` chain; error/null/poison
branches are retained in the complete callback exports.

## Verification and remaining gaps

[validation.txt](validation.txt) preserves exact checks and results. `make doctor
verify` and `make reproduce` passed. No build was required. Source, registries,
prior packets, and gates are unchanged. Full-suite/catalogue coordination
remains with the coordinator.

No Rust implementation, byte-equivalent reconstruction, full ownership census,
clock implementation identity, or full-component gate is claimed. No operand
normalization is used. Unwind information establishes ranges, not source names.
The time-add helpers' implementations and exceptional calendar fallback are
boundaries here; the established slot identities do not re-prove their behavior.
Clock failures, contention/unwinding, and arbitrary indirect callers remain open.
Next question: independently reconstruct the complete 433-byte grace predicate,
including its calendar-overflow fallback, against these bound helper/data edges.
