# RE-010 #3919: downstream linked-ID union and reciprocal ownership

Component: exchange, trading orchestration/modify-order ownership boundary.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout: `da4caa96438383dcc5b7e4ad0de4d434ebf95bcf`.
New checker and narrative are independently authored MIT work. Static analysis
only; no captured execution/emulation, copied inferred source, byte transplant,
implementation-identity credit or gate change.

## Question and overlap

The preceding `RE-010-i3919-exchange-ownership-link-filter` packet leaves
`0x58edb20` opaque: does it replace, append or deduplicate the supplied list,
and who releases that allocation? This packet resolves that downstream step.
Existing destination elements stay intact. Each incoming ID absent from the
current destination list is appended in incoming order. A second pass updates
reciprocal fields for **every incoming ID**, including duplicates and IDs already
present in the destination. That pass also occurs when the destination lookup
fails. Finally the incoming allocation is released when its capacity is nonzero;
the descriptor is not installed wholesale into the destination.

Checked current packets, catalogue components and seed-candidates: exchange
owns trading orchestration; seeds explicitly contain no inferred addresses.
The function appears in orderbook inventories and residual ledgers, but those
records do not establish these semantics. The preceding packet supplies the
modify caller and filtered input contract. The one authorized fetch advanced
origin/main to `a3b36188d` (full revision retained in `offline.log`). Its changed
exchange files concern isolated reserves; there is no competing downstream
link-merge recovery. Prior commits and packets remain untouched. No inventory
or literal interpretation changed, so `make reproduce` is not applicable.

## Original binary observations

All addresses are ELF VAs, mapped through actual sections. Complete FDEs:

| Role (inferred) | Half-open extent | FDE record |
| --- | --- | --- |
| Linked-ID consumer | `0x58edb20..0x58ee311` | `0x1389eb8` |
| Eight-byte vector growth wrapper | `0x43bbcd0..0x43bbd34` | `0xea479c` |

The replay completely decodes both extents, retains their SHA-256 hashes, and
exports 921 selected bytes / 218 instructions without normalization masks.
Scanning `.text` E8/E9 candidates and decoding their containing FDEs yields:

| Call site | Containing FDE |
| --- | --- |
| `0x5563242` | `0x5561980..0x55650a3` |
| `0x5566972` | `0x55650b0..0x55687d3` |
| `0x58f8969`, `0x58f8c6e` | `0x58f87f0..0x58f8d2e` |

This is a direct-call census, not an indirect-reference exclusion. The latter
two sites are the singleton and filtered-list handoffs recovered previously.
The two additional orchestration caller contracts are not recovered here.

At entry let B=RDI, U=RSI, N=RDX and V=RCX. Their inferred roles are book,
20-byte identity, destination ID and consumed vector descriptor. V is saved
at stack+8; N at stack+0x68. V+0, +8, +0x10 are capacity, pointer and length.
The first lookup calls `0x4ef4010(B,N)`. Its slab branch bounds-checks the
returned index against B+0x10 (failure leads to panic), obtains a slab index,
then checks slab length, tag !=2 and all 20 identity bytes. These latter three
failures go to `0x58ede1a`, the reciprocal pass entry, rather than early return.
A successful slab selection sets D=slot+0x20. Other lookup representations
select D through `0x58ee1c2`, adding eight bytes when the candidate tag is 2.
Their search internals remain opaque.

### Destination merge

For found D and nonempty V, `0x58ee201` passes D+0x30 as the destination
vector descriptor, reads its length at D+0x40, and traverses input words in
8-byte increments. At `0x58ee240..0x58ee24f`, each word is compared against
**the entire current destination length**, including words appended earlier in
this same invocation. Equality skips append. Reaching the end takes the append
path; it grows only when length equals capacity. The store at `0x58ee210` is
followed by incrementing length and writing D+0x40. No existing element is
removed or overwritten by this loop. Therefore pre-existing duplicates survive,
new duplicates append only once, and the order of newly appended IDs is their
first occurrence order. This is an inference by induction over the decoded
loop, assuming valid nonaliasing vectors and successful opaque helper returns.

Call `0x58ee268` resolves through RELATIVE slot `0x64e5048` to `0x43bbcd0`.
That wrapper passes element size/alignment 8 to `0x43bd550`; its successful
return writes pointer and capacity into the descriptor. The caller reloads
D+0x38 after growth. The lower allocation helper and failure behavior are not
claimed reconstructed. When incoming length is zero, the merge loop is skipped,
even if incoming capacity is positive.

### Reciprocal pass and release

After a nonempty merge, `0x58ee277..0x58ee290` reloads the original input
pointer/capacity and reaches `0x58ede49`. The absent-destination path reaches
that same entry after loading the original length. It does not require an
append to have happened. RBX traverses the original input allocation once;
`0x58edec8` looks up each incoming word with the copied identity. A successful
slab match sets RAX=slot+0x20; missing slot/tag/identity skips the writes and
advances. The successful writes at `0x58ede7c` and `0x58ede89` are qword
`[RAX+0x10]=1` and `[RAX+0x18]=N`. Non-slab successful paths select a base with
an eight-byte tag adjustment at `0x58ede70`. This supports the inferred
optional backlink role, not a complete named Rust type or enum layout.

The loop never tests whether an ID was newly appended. Repeated input IDs
therefore repeat their lookup and possible reciprocal write. In particular,
missing destination does not imply no changes elsewhere. This is observable
control-flow/data-flow evidence, not a claim about externally reachable states.

At loop completion, original pointer and capacity are restored at
`0x58ee191`. The capacity test at `0x58ee19b` dominates the sole normal RET
`0x58ee1ba`. Nonzero capacity calls slot `0x64df4a0` with original pointer,
size `capacity << 3`, and EDX=0; RELATIVE relocation binds it to `0x635de30`.
Its deallocator role is inherited from prior allocator evidence. Zero capacity
skips the call. Empty input uses this same release path. The target descriptor
fields are not cleared before return, so callers must treat its ownership as
consumed. Cleanup landing pads are included in the full FDE hash but are not
part of the normal-return proof; no LSDA or exception-safety claim is made.

## Replay and controls

From repository root, Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42:

```sh
python3 -B research/work-items/RE-010-i3919-exchange-ownership-link-merge/verify.py
python3 -B tools/verify_packets.py
(cd research/work-items/RE-010-i3919-exchange-ownership-link-merge && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates observations; normal replay requires exact equality.
Raw records include selected bytes/disassembly, FDE hashes, call bindings,
direct xrefs, all branch edges and 11 boundary CFG paths. Controls cover empty
input with found/missing destination, existing ID, nonmatching scan step, absent
ID with/without growth, merge-to-reciprocal transition, missing destination
still entering reciprocation, reciprocal slab hit/miss and nonzero release.
These are static paths, not runtime fixtures. Calls are opaque fallthroughs in
the normal graph; no guarantee that they return is assumed.

84 explicit instruction assertions each reject a one-byte mutation while
hash/retained-record checks are bypassed. These controls validate anchors, not
all possible corruptions. Whole-FDE hashes and artifact SHA bind the remaining
CFG input. Invalid vector layouts, aliasing, overflow, allocation failure,
lookup helper mutations and exceptional transitions are outside the premise.
`make -j2 doctor verify` passed; verbose logs are under ignored work/. Doctor
reports analysis readiness true and exact rebuild readiness false. Full suite
and catalogue are assigned to the coordinator, not claimed here.

## Remaining work

No Rust implementation, compiled comparison or full exchange identity is
claimed. Recover `0x4ef4010`, the alternative lookup representations, lower
growth/deallocation closure and LSDA cleanup edges before extending this to a
complete implementation contract. Next exchange question: determine input
vector provenance and ownership at the newly identified orchestration calls
`0x5563242` and `0x5566972`, including whether they rely on the missing-target
reciprocal update behavior.
