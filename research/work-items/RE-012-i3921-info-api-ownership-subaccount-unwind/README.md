# RE-012 #3921: subAccounts partial-construction destruction

Component: info-api; worker 41; static observations, no gate change.
Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference HEAD eb6425392be84eb96e668a6a722d368eb01fd938; fetched main
a3b36188d87ce1d2586de20425b261b58850664f.

## Question and overlap

The prior subaccount-rows packet leaves partial-row destruction and exception
call-site mapping unresolved. Existing RE-012-i3929-spot-state-reply and
RE-012-i3929-clearinghouse-state-reply address the state producers, so this
packet follows their caller's ownership. README address searches found no
analysis of 0x2313690, 0x2329000 or 0x2e021a0 beyond the predecessor's opaque
helper mention. Fetched main adds no competing info-api packet. The seed
catalogue has no inferred seeds; the query map supplies request association,
not function bounds. All prior packets and commits remain intact.

## Findings

All addresses are unrebased ELF virtual addresses. observations.json retains
FDE/CIE/LSDA addresses, body digests, direct branches, calls and relocations.
Seven independently parsed FDE extents:

| Start | Exclusive end | Role |
|---|---|---|
| 0x297acc0 | 0x297ae87 | request reader |
| 0x234e4a0 | 0x234e5ed | collector |
| 0x2cfa630 | 0x2cfa7f2 | row constructor |
| 0x2313690 | 0x23136ec | outer vector destruction |
| 0x2329000 | 0x2329147 | initialized rows destruction |
| 0x230f360 | 0x230f401 | complete row destruction |
| 0x2e021a0 | 0x2e0221f | completed first-helper result destruction |

### Staged constructor ownership

LSDA maps first state call 0x2cfa6c8 -> 0x2b91f90 to pad 0x2cfa7d4.
That path conditionally releases the copied name (R14 size, R15 pointer).
Second state call 0x2cfa6ef -> 0x296a390 instead maps to 0x2cfa7c5:
it passes stack +0x20, the completed first result, to 0x2e021a0, then joins
name cleanup. Both resume unwinding. This establishes the distinction
between failure before and after ownership of the first helper result.
Cleanup of partial allocations inside the producers remains unproved.

Collector call 0x234e54c maps to pad 0x234e5cd. RBX starts at zero and
increments at 0x234e562 only after construction and the 344-byte memcpy
return. The pad writes RBX at stack +0x28 and passes the descriptor starting
at stack +0x18 to 0x2313690: allocation capacity, original allocation
pointer, initialized count. Capacity is saved before the loop and is not
replaced with count. The failing row is the constructor's stack temporary;
it is not included in the committed prefix. The memcpy has zero landing pad;
that metadata does not prove arbitrary imported code cannot throw.

### Length and capacity are independent

0x2313690 calls 0x2329000 then conditionally frees capacity*344 backing
bytes. Its exception pad 0x23136c6 also frees backing storage before resume.
0x2329000 reads descriptor pointer +8 and count +16, then for each of count
rows at stride 344:

1. Frees name pointer +0xb0 if capacity +0xa8 is nonzero.
2. Reads nested vector capacity/pointer/count at +0xc0/+0xc8/+0xd0.
   Visits count 144-byte elements, freeing each element's pointer +0x28
   when capacity +0x20 is nonzero. It then frees nested_capacity*144 backing
   bytes (shift by 4 followed by multiply by 9).
3. Calls 0x2314660 on the row base for the remaining flattened state.
   That helper remains opaque here.

0x2e021a0 independently has the same nested vector drop at relative
offsets 0/8/16, confirming the constructor cleanup consumes the first
result's vector, not the complete row. It has no LSDA.

If 0x2314660 unwinds, LSDA maps its call to 0x2329116. Before calling it,
the normal loop increments processed count and saves the next row pointer.
The landing loop decrements remaining count before visiting each subsequent
row with 0x230f360. It therefore skips the current row whose name and nested
vector are already destroyed. The complete-row helper repeats those two
drops then tail-jumps to 0x2314660. These are valid-descriptor observations,
not malformed-input behavior claims.

### Other unwind edges and remaining closure

Reader selector, lookup and collector calls map to 0x297ae67, conditional
request-string free and resume. Collector destructor call maps to 0x234e5e7
with action 1; row-loop cleanup call maps to 0x2329141 with action 1.
Both pads call GOT 0x64df4c0. Action/type tables and that helper's semantics
remain undecoded; no catch or double-panic behavior is claimed.
Deallocator GOT 0x64df4a0 resolves via R_X86_64_RELATIVE to 0x635de30.
Register-indirect calls are tied to actual in-body r13 loads of this slot.
Allocator internals remain outside scope. Absence of LSDA in two destructors
does not establish non-unwinding behavior.

## Replay and verification

From the authorized /home/user/jobs/7 Linux checkout:

    python3 -B research/work-items/RE-012-i3921-info-api-ownership-subaccount-unwind/replay.py
    (cd research/work-items/RE-012-i3921-info-api-ownership-subaccount-unwind && sha256sum -c MANIFEST.sha256)

--record regenerates observations and compact raw output from the authenticated
ELF. Python 3.12.3, Capstone 5.0.7 x86-64 detail mode, pyelftools and repository
fde_extents parser. No target execution, emulation or normalization masks.
The local LSDA parser supports omitted LPStart, omitted/0x9b type encoding
and ULEB call-site encoding; unsupported forms fail closed. Recorded bytes
cover the header and call-site table, not interpreted type/action tables.

Passed: seven exact FDE extents, complete instruction decoding, aligned CFG
edges and LSDA ranges, 56 independent semantic anchors, 12 expected
call-to-pad associations, eight landing-range start/last/end boundary controls.
Nine mutations rejected before saved-record comparison: prefix overwrites
capacity; wrong outer stride; count/capacity confusion; name capacity offset;
nested stride/multiplier; remaining-row decrement; helper count offset; and
lost completed-helper cleanup. These test static predicates, not execution.

make -j2 doctor verify passed (analysis-ready, not exact-rebuild-ready):
9,665 manifests / 70,629 entries, one grandfathered absent-file row.
make -j2 reproduce passed both inventories. Verbose logs are ignored under
work/worker41-followup/. offline.log retains focused results.
Full suite/catalogue are coordinator-owned and not claimed.
A controller heredoc write failed before execution with no space left on
device; retry through the authorized single-command ./run form succeeded.

## Limits and next question

No Rust implementation or compiled comparison, no byte identity credit,
no gates changed. Exact source types remain layout/name inferences from the
prior response packet. No binary-wide caller census or whole-component
read-only/identity claim. Next: destruction at 0x2314660, its own unwind
behavior, and action/type tables for the action-1 pads. These unresolved
helpers prevent complete exception-closure credit.
