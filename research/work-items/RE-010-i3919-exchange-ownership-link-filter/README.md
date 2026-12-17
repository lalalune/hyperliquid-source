# RE-010 #3919: modify's post-placement linked-order filter and vector handoffs

Component: exchange, with an orderbook boundary. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Independent static observations; new checker/docs are MIT. No inferred source
was copied, no captured code was executed or emulated, and no gate is changed.

## Gap resolved and overlap

`RE-006-node115-modify-cancel-replace` explicitly excludes post-place internals
and leaves their semantics unresolved. `RE-010-i3929-modify` names the handoff
at `0x555fd69` but checks only its direct target. This packet resolves a part
of that handoff that matters to reconstruction: **the saved linked-order list
is filtered in place before it is forwarded; it is not blindly copied to the
new order.** Its capacity and allocation pointer survive the filter, while the
forwarded length is the retained count. Two optional relationship handoffs occur
between the filter and the final vector handoff.

The catalogue assigns trading orchestration to exchange; its seed catalogue
contains no inferred address seeds. Prior #115 packets and decoded FDEs are the
leads here. Changes are confined to this new packet. No inventory or literal
interpretation is changed; `make reproduce` is not applicable.

## Original boundaries and callers

All addresses are original ELF VAs; the checker derives file offsets from ELF
sections rather than assuming a load bias. FDEs are half-open:

| Role (inferred name) | FDE range | FDE record |
| --- | --- | --- |
| Post-placement helper | `0x58f87f0..0x58f8d2e` | `0x138a44c` |
| Linked-ID predicate | `0x58ec190..0x58ec477` | `0xfb468c` |
| Selected modify caller | `0x555f0d0..0x5560d51` | `0x1359758` |

Whole-`.text` E8/E9 candidate scanning, followed by decoding the containing
FDE from its start, finds two direct calls to `0x58f87f0`: `0x555e0d9` in
`0x555d440..0x555f0c1`, and `0x555fd69` in the selected caller. This is a direct
call census, not proof against computed or relocation-based references.

The selected caller tests placement word `0x1a2` at `0x555fcb5`, result flag
bit 0 at `0x555fd06`, and saved lookup tag 2 at `0x555fd1a`. Along the observed
successful flagged path, tag 2 skips this helper. Otherwise `memcpy` copies
`0xb8` bytes from stack+`0x448` to stack+`0x690`, and the latter is RCX at the
call. The `memcpy` slot is verified as GLOB_DAT symbol `memcpy`, not inferred
from instruction shape. The earlier packet owns the provenance of this saved
lookup payload and the placement result; this packet does not repeat it.

## Filter observations

Let `B`, `U`, `N`, `C` denote entry RDI, RSI, RDX, RCX. B is the book/context,
U the 20-byte identity, N the replacement identifier, and C the saved payload
(role names inferred from the established caller). Direct offsets remain the
contract even if these names change.

The helper saves C+`0x30` as capacity, C+`0x38` as pointer P and C+`0x40` as
length L. It also saves four relationship words at C+`0x10`, `0x18`, `0x20`,
`0x28`. The first loop tests entries in increasing index order. Both predicate
sites (`0x58f8893`, `0x58f88f1`) pass B, a fresh 20-byte copy of U, and P[i].
**Exactly return byte DL=2 is removed; all other return bytes are retained.**
The predicate's returned pointer RAX is not used by this filter.

Before the first removed entry, RBX is the scan index. The first removed entry
leaves RBX at its index and starts R12 at RBX+1. Thereafter R12 is the read
index and RBX is the write index. A retained entry is reloaded from P[R12]
and written to P[RBX] at `0x58f8904`; RBX increments only on that path. R12
increments for both decisions. Thus, assuming normal predicate returns without
mutation of the input list, retained entries preserve order, duplicates are not
removed, and the final RBX is the retained length. The first loop avoids stores
before any hole. No list element is read for L=0.

This is an induction over the completely decoded loop CFG: after a hole,
`0 <= write < read <= L`, the prefix P[0..write] consists of retained earlier
entries, and unread P[read..L] has not been overwritten. Advancing read while
conditionally advancing write preserves that invariant. The verifier records
all filter CFG edges and requires one normal exit (`0x58f890d`) and only the
two predicate calls. Boundary paths cover empty, singleton retained, singleton
removed, retained after a hole, and removed after a hole. These are static paths,
not executions with synthetic target state.

Selected predicate evidence explains why both 0 and 1 survive: on its slab
branch an out-of-range slot or slot tag 2 returns 2; a 20-byte identity mismatch
produces 2, while equality produces 0 (`setne r10b; add r10b,r10b`). The nested
lookup's successful tail writes 1 at `0x58ec44a`. The full fallback searches and
helper `0x4ef4010` are not reconstructed here. We therefore retain the raw
DL!=2 predicate rather than claiming a complete order-existence abstraction.

## Relationship and allocation handoffs

After filtering, RBP is reloaded with original capacity. On normal returns:

| Guard | Call and observed arguments |
| --- | --- |
| C+`0x10` equals 1 | `0x58f8969 -> 0x58edb20`: B, U, C+`0x18`, and a newly allocated singleton descriptor `{1, pointer, 1}` containing N |
| Bit 0 of C+`0x20` set, plus lookup success | `0x58f8c43 -> 0x58e48e0`: B, copied U, N, C+`0x28` |
| Every normal return | `0x58f8c6e -> 0x58edb20`: B, U, N, descriptor `{original capacity, original P, retained count}` |

The second guard alone does not guarantee the call: the intervening lookup
can skip it. Those lookup internals and the effects of both relationship
callees are excluded. These are call contracts, not a claim that either helper
necessarily updates a particular order or retains the input allocation.

The final descriptor handoff dominates the sole normal RET at `0x58f8c9a`, as
does the filter exit; the checker verifies this by cutting each node in the
normal CFG. After the handoff there is no local free of P on the normal path.
The remaining cleanup uses C+`0x58`, C+`0x60` and a size multiplier 32, distinct
from the filtered 8-byte elements. Slot `0x64df4a0` resolves to `0x635de30`;
its deallocator role is inherited from prior allocator evidence, not proved by
this packet. The singleton allocator slot `0x64df480` resolves to `0x6355830`.
Unwind code is within the retained FDE hash but is not covered by the normal
CFG claim; no exception safety or rollback conclusion is made.

## Replay and results

From `/home/user/jobs/4` (or an equivalent repository root):

```sh
python3 -B research/work-items/RE-010-i3919-exchange-ownership-link-filter/verify.py
python3 -B tools/verify_packets.py research/work-items/RE-010-i3919-exchange-ownership-link-filter
(cd research/work-items/RE-010-i3919-exchange-ownership-link-filter && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42. ELF parsing uses the existing
`tools/elf_index.py` and `tools/fde_extents.py`. No build or runtime harness is
needed. `--write` regenerates `observations.json`; normal replay demands exact
agreement. That compact raw record retains bytes/disassembly for five windows
(940 bytes, 223 instructions), three complete FDE hashes, direct xrefs, decoded
CFG edges and boundary paths. There are no normalization masks or byte-identity
credits. `offline.log` is the original successful replay output.

The 65 explicit instruction assertions each reject a changed-byte control
with target/body hashes and retained-window comparisons bypassed. This tests
the stated anchors, not all possible corruptions or arbitrary input validity.
Full body hashes protect the remaining normal-graph input. Allocation failure,
invalid vector lengths and malformed object layouts are outside the valid
native-object premise.

`make -j2 doctor verify` passed (full verbose output under
`work/worker19-doctor-verify.log`): analysis tools ready, artifact hashes and
signatures accepted, 39 imports verified, 9,654 manifests / 70,560 entries
verified. Doctor still reports exact rebuild readiness false. Full suite and
catalogue validation are reserved for the coordinator. The initial pull and a
later fetch failed with `fatal: fetch-pack: invalid index-pack output`; the
plain fetch retry succeeded, updating origin/main to
`ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Its work-item diff was inspected
before committing: the new exchange work concerns isolated reserves and does
not overlap this post-placement filter. The analysis checkout was not rebased.

## Remaining gaps

No Rust implementation or compiled comparison is supplied. The filtered
sequence is established under valid nonaliasing storage, stable identity/list
contents across opaque predicate calls, SysV callee preservation and normal
returns. The full predicate, relationship callees, allocation ownership beyond
the handoff, other codegen copies and exceptional edges remain open. FDEs and
selected windows do not define a whole-exchange denominator.

Next bounded question: trace `0x58edb20`'s destination list writes and reciprocal
updates to determine whether the handoff appends, replaces or deduplicates the
retained IDs, and where the consumed allocation is freed.
