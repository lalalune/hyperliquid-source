# RE-012 #3927: bind error receiver and enclosing-allocation ownership

Component: node-runtime, with dependency ownership edges. Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `67b1781d97d86a04cd87e2ade26c72bcfe91ea09`. New code is MIT.
All addresses below are linked ELF VAs; ends are exclusive. Static reads only.

## Resolved question and overlap

For an error produced by the bind poll's conversion call, which destructor
is selected by the later frame-based indirect call, and does it own the
allocation containing the error? This packet connects the producer, retained
receiver, dispatch relocation, normal destruction and exceptional cleanup.
It does not claim new source or byte matches for already compared helpers.

The prior listener-retry and retry-state packets leave the virtual error
release unresolved. The TCP-anyhow-link packet already compares the conversion
and construction helpers and identifies their dispatch table; wave20 already
compares the std I/O-error drop. Those results do not connect the specific
bind-frame receiver to its eventual heap owner. The two earlier worker-11
packets concern operation cleanup and terminal-state diagnostics. This packet
adds the constructor-to-receiver connection and distinguishes the heap owner
from the temporary construction cleanup. The catalogue seed file contains no
inferred address seeds. See validation.txt for latest-main overlap review.

## Observations

The four fully decoded dependency FDEs are:

| FDE | Bytes | Observed role |
| --- | ---: | --- |
| `0x2a026d0..0x2a02734` | 100 | Preserve incoming error word; obtain 48 auxiliary bytes; call constructor |
| `0x2a02200..0x2a02292` | 146 | Allocate and initialize the enclosing 64-byte object |
| `0x2a01b00..0x2a01baa` | 170 | Dispatch-selected destructor, including enclosing allocation release |
| `0x29f18a0..0x29f192b` | 139 | Construction-temporary cleanup, excluding enclosing allocation release |

The constructor installs `0x6444c48` at object+0, copies the 48 incoming
auxiliary bytes to object+8..+0x38, and stores the original error word at
object+0x38. A call through `0x64df480` requests 64 bytes; a zero result
branches to the allocation-failure call with arguments 8 and 64. On the
normal return, all 64 bytes are copied to the returned allocation.
The table's first entry is **R_X86_64_RELATIVE → `0x2a01b00`**. This is
an error dispatch table, not a Rust trait table with size/alignment entries.
Only its first slot is needed for, and credited to, this receiver proof.

The bind conversion calls at `0x2a64854` and `0x2b90cb6` return the object
in RAX. Both sequences set RBP=2, save the result and, on that discriminant,
store RAX at frame+0xd0. The ordinary and exceptional frame-based drop sites
clear byte +0xc8, load RDI from +0xd0, load RAX from [RDI], then call [RAX].
For this constructor-produced object, that call therefore selects `0x2a01b00`
with the **allocation base**, not the embedded I/O error at base+0x38.

| Owner | Ordinary call | Exceptional call | Receiver field |
| --- | --- | --- | --- |
| Poll A `0x2a64130` | `0x2a6470f` | `0x2a64b9d` | frame+0xd0 |
| Poll B `0x2b905a0` | `0x2b90b71` | `0x2b90fff` | frame+0xd0 |
| Retry cleanup A `0x2ab0370` | `0x2ab040f` | `0x2ab0461` | argument+0x80 |
| Retry cleanup B `0x2c96930` | `0x2c969cf` | `0x2c96a21` | argument+0x80 |

Both initialization and resume paths put frame+0x50 into stack+0x58;
the checked retry-cleanup calls pass that saved pointer. Consequently
argument+0x80 aliases frame+0xd0, and argument+0x78 aliases frame+0xc8.
The two additional stack-loaded virtual calls (`0x2a64bc4`, `0x2b9102f`)
are explicitly **unresolved here**. No whole-ELF virtual-call census is claimed.

### Destruction and exceptional ownership

The selected owning destructor examines dword +8. If it is not 2, it skips
auxiliary cleanup. Otherwise it reads dword +0x30: 0 or 3 invokes the helper
at `0x2325e00` on +0x10, followed by conditional buffer release using pointer
+0x18 and size `qword(+0x10) * 56`; 2 skips it; other values enter a diagnostic
call. These are raw tags, not inferred public enum names. The dependency's
backtrace interpretation comes from prior licensed-source comparisons, not
from these tag values alone.

The normal continuation calls `0x29eca70` on object+0x38, then tail-transfers
to slot `0x64df4a0` with the original object pointer, size 64 and EDX=0.
That slot relocates to `0x635de30`; its internals remain outside this packet.
The non-owning temporary helper instead tail-calls `0x29eca70` on +0x38
without freeing an enclosing 64-byte allocation. Substituting these helpers
would therefore change allocation ownership despite their similar prefixes.

Actual LSDA rows establish the exception distinctions:

* Failure of the auxiliary capture call in `0x2a026d0` reaches cleanup of
  its saved original word via `0x29eca70`. The constructor call has landing 0.
* The constructor's allocation-failure call reaches `0x29f18a0` on its stack
  aggregate, then resumes unwinding. An exception from that cleanup reaches
  the panic-in-cleanup slot.
* In `0x2a01b00`, an exception from the embedded I/O error drop goes directly
  to enclosing allocation release, without a second I/O error drop.
* The diagnostic branch instead lands at an I/O error drop, then releases
  the enclosing allocation and resumes. If that cleanup drop itself throws,
  its action-1 edge reaches the panic-in-cleanup slot.
* The non-owning helper's diagnostic landing drops +0x38 and resumes,
  without freeing the surrounding stack aggregate.

The backtrace-content helper call has no matching cleanup row in the owning
helper; the corresponding non-owning row has landing 0. Neither observation
proves that the external helper cannot unwind. Exception action/type semantics
beyond the recorded indices are not interpreted.

## Replay and controls

From repository root:

```sh
p=research/work-items/RE-012-i3927-node-runtime-ownership-error-dispatch
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The no-argument replay only reads the ELF and tracked records. `--write`
regenerates this packet's records and compact original disassembly. It uses
repository ELF/FDE readers, pyelftools and Capstone; no prior worker packet
is imported. See validation.txt for tool versions and exact check results.

The replay checks the full target digest, exact FDEs, complete instruction
decoding, local direct-branch boundaries, LSDA row/landing boundaries,
constructor copies, both receiver aliases, each drop-site prefix, the actual
RELATIVE entry and nine selected exception edges. It retains all four small
helper bodies and selected caller witnesses, not whole poll dumps.

Corruption controls run semantic checks before saved-record equality: replace
each checked ownership instruction with NOP bytes, corrupt every selected
indirect call, redirect dependency/table relocations to a different valid
method, redirect RIP operands by eight bytes, change selected LSDA landing
edges, and truncate each complete helper. The initial replay rejected an
incorrect hand-calculated sibling address delta; this was corrected against
full-FDE decoding before saving evidence. No failed candidate is counted.

## Scope, assumptions and remaining gaps

The receiver conclusion is conditional on the object being produced by the
checked constructor, normal returns, valid initialized/resumed frames, and
preservation of the owned error across intervening borrowed formatting and
timer operations. This is a static producer/consumer binding, not a proof of
all intervening memory effects, every branch's feasibility or all possible
producers of these fields. External routines and valid object layouts remain
preconditions. No arbitrary-byte input contract is inferred.

Four complete dependency bodies total **555 bytes**; caller bodies are decoded
for boundaries but not counted as new full-function findings. Eight selected
frame dispatch sites are bound; two stack receivers remain unbound. No Rust
implementation, new compiled comparison, normalization mask, runtime behavior,
full helper transitive closure or whole-poll identity is claimed. The two
2727/2722-byte bind polls remain unmatched against the registered 2550-byte
candidate. No source, registries, generated files, existing packets or gates
change. Next: bind the two stack receivers and establish the precise compiler
graph that produces the unmatched poll's remaining unwind/register layout.
