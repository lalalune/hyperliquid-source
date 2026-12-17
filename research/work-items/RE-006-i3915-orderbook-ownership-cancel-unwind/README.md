# RE-006 #3915: post-unlink event and removed-order cleanup ownership

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Component: orderbook. Static observations plus explicitly bounded ownership
inferences; no gate, source identity or runtime-equivalence claim.

## New result and prior boundary

The selected cancel/unlink caller **retains cleanup responsibility for the
removed order after event publication**. Before publication, a failing event
grow selects a pad that drops the pending event and then the removed order.
After publication, selected map/notification calls instead select the
removed-order-only pad. A later payload relocation changes that cleanup
argument from `rsp+0x3c0` to `rsp+0xd0`. On normal return, the same two nested
storage fields are released inline. These are local cleanup obligations, not
proof of transactional rollback or absence of aliasing.

Prior `RE-006-node115-book-order-unlink`, `book-level-removal` and
`book-tree-level-lookup` establish removal and the level handoff but leave later
caller effects and unwind open. `RE-006-i3915-orderbook-core-drops-and-lookup`
already reconstructs the 57-byte core destructor at `0x5957f70`; that body is
credited, not claimed as a new reconstruction. `RE-006-node115-unlink-append-join`
only records call order and leaves wrapper internals open. This packet adds the
actual **LSDA-to-cleanup connection and payload offsets in one wrapper**, plus
22 exception-table call-site witnesses across the two 2,868-byte twins.

Repository overlap checks searched those addresses and cleanup sites in current
RE-006 packets. Catalogue seed-candidates has no inferred address seeds and
explicitly directs research to digest-bound work items. The 3,136-byte twins
were inspected for their exception-table shape but are outside this packet.

## Original coordinates and ownership transitions

All addresses are ELF VAs. Caller FDE `0x58e1400..0x58e1f34`, FDE record
`0x138985c`, CIE `0x103d604`, LSDA `0x3d6934`. Its twin is
`0x58e1f40..0x58e2a74`, FDE `0x13898b0`, LSDA `0x3d69e0`.
Their 168-byte LSDA records are raw-identical. `records.json` preserves those
bytes, complete decoded call-site tables, and original selected instructions.

1. After unlink at `0x58e1a8c`, tag 2 branches away. Otherwise the caller copies
   `0x110` bytes from output `rsp+0xd0` to `rsp+0x3a0`. The inner core is at
   `+0x20`, hence `rsp+0x3c0`. Empty-level removal and its returned-value cleanup
   precede the call at `0x58e1b0c` to `0x58eb380`, which receives a pointer to the
   removed order and context `r13+0x90`. Its `0xa8`-byte result is saved at
   `rsp+0x4b0`. That callee's complete contract is not established here.
2. The pending event at `rsp+0xd0` is tagged 3. Equality of vector length and
   capacity branches to the grow slot at `0x58e1c8c`. On success, the caller
   copies `0x2c8` bytes to `buffer + length*0x2c8`, then increments vector length
   at `0x58e1cc3`. This is the observed publication point, assuming the existing
   copy/grow contracts. It is not a claim that all event bytes are initialized
   by the selected windows.
3. Before that copy, `0x58e1c97` sets `r13 = rsp+0x3c0`. After publication,
   calls at `0x58e1d04`, `0x58e1d20`, `0x58e1d31`, and `0x58e1d69` share a pad
   which passes this saved pointer to the core destructor. No event destructor
   is on this selected local pad path.
4. At `0x58e1d6e`, the `0xb0` bytes after the core tag are copied from
   `rsp+0x3c8` to a temporary. Tag 2 bypasses the later payload path. Otherwise
   the tag is stored at `rsp+0xd0` and those bytes copied to `rsp+0xd8`. The
   subsequent slot call at `0x58e1dda` now has a pad dropping `rsp+0xd0`.
5. Normal cleanup loads capacity/pointer pairs at `rsp+0x100/+0x108` and
   `rsp+0x128/+0x130`. These are exactly relocated core `+0x30/+0x38` and
   `+0x58/+0x60`, matching `0x5957f70..0x5957fa9`. The first skips only zero
   capacity and passes `capacity<<3`; the second skips signed nonpositive
   capacity and passes `capacity<<5`. Thus zero skips both, 1 takes both,
   and the signed-MIN and all-ones bit patterns skip only the second guard.
   Both use slot `0x64df4a0`, RELATIVE target `0x635de30`, with `edx=0`.
   Field names and valid native capacity bounds remain inherited hypotheses.
   SysV callee-saved registers and valid native structures are assumed.

## Exception-table proof (first caller)

Ranges are half-open; the verifier tests both endpoints and one-byte exterior
controls. Action numbers are retained, not interpreted as Rust exception types.

| Call(s) | Landing pad | Selected local cleanup |
| --- | --- | --- |
| unlink `0x58e1a8c` | `0x58e1ed3` | Earlier admission state; outside new ownership claim |
| level removal `0x58e1ad6`, returned-level drop `0x58e1aed`, result builder `0x58e1b0c` | `0x58e1e91` | Core at `rsp+0x3c0` |
| optional payload helper `0x58e1b82` | `0x58e1e7f` | Temporary `rsp+0x4b0` via `0x5953470`, then core `rsp+0x3c0` |
| event grow `0x58e1c8c` | `0x58e1e67` | Pending event `rsp+0xd0` via `0x5948db0`, then core `rsp+0x3c0` |
| `0x58e1d04`, `0x58e1d20`, `0x58e1d31`, `0x58e1d69` | `0x58e1ea1` | Saved `r13` core pointer |
| late slot call `0x58e1dda` | `0x58e1ec1` | Relocated core at `rsp+0xd0` |

The selected paths converge on `0x58e1f21`, calling `0x5957f70`, then
`_Unwind_Resume` at `0x58e1f29`. The first two intermediate destructor calls
have their own action-1 exception-table entries; no claim that those calls
return or that double-unwind behavior is recovered. The twin's witnesses are
at `+0xb40`; only its exception-table relationship is newly verified, not its
complete cleanup dataflow. No whole-text incoming-xref census is claimed.

## Replay and controls

From `/home/user/jobs/4` (or another repository root with the authenticated ELF):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-i3915-orderbook-ownership-cancel-unwind/verify.py
(cd research/work-items/RE-006-i3915-orderbook-ownership-cancel-unwind && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, repository `fde_extents` and MIT-authored image/fact/LSDA
helpers are used. GNU objdump 2.42 supplied an independent inspection view; durable
raw instructions and original bytes are in `records.json`. No target code is
executed or emulated. No literal/inventory inputs are interpreted, so reproduce
is not required for this packet. No build is performed.

`checks.json` is actual replay output: 7 selected windows / 642 bytes, 133 decoded
instructions, 59 checked facts, 58 changed instruction operands rejected with
the target/window digest guards intentionally bypassed, and 22 LSDA witnesses
with half-open boundary and changed-pad controls. All 22 witnesses are also
checked as actual call instructions decoded from their owning FDE starts, with
exact bytes and call operands retained. Full target digest, FDE/LSDA
identity, instruction boundaries and raw bytes are checked separately. The
checker reuses parsers; mutation rejection proves sensitivity of these checks,
not an independent runtime oracle. There is no normalization mask or new Rust
comparison.

`make -j2 doctor verify` passed; verbose output remains in
`work/worker21-doctor-verify.log` (9,654 manifests / 70,560 entries checked).
Full suite/catalogue validation is assigned to the coordinator. Fetch freshness
failed: `timeout 45 git fetch origin main` returned 124 without output; a 30-second retry also returned 124. Both
local HEAD and cached origin/main were the reference commit above; latest
remote main is not asserted.

## Remaining gaps

Complete result-builder/event semantics, optional payload helper, other caller
branches, both larger twins, allocator/helper closure, alias freedom, and
exception personality/action semantics remain unproved. The cleanup routes do
not establish rollback of slab, level, or published events. Next: map the late
slot target and argument ownership to determine whether it borrows or consumes
any nested order storage. No component gate changes are requested.
