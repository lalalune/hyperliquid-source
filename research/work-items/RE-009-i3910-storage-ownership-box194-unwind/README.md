# RE-009 #3910: boxed tag-194 cleanup and composed unwind ownership

- Component: storage/snapshot caller ownership of shared cleanup helpers.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source revision: `8bfffc55d` (earlier worker commits preserved).
- Claim: observed instructions, FDE/LSDA ranges, dispatch and allocator relocation;
  inferred allocation/cleanup terminology; concrete Rust types remain unknown.
- Scope: close the parent tag-194 exceptional transition and compose it with
  the complete tagged-word child. Static-only, offline; no target execution.

## Missing proof and overlap

The selector-drop packet recovered normal tag-194 dispatch but expressly left
LSDA behavior open. The span-record-cleanup packet mapped `0x2308f50` and noted
exceptional release sites without interpreting its tagged-word partition or
composing its unwind with the enclosing 40-byte box. The nested352 packet
addresses different helpers. This packet supplies that missing ownership link;
it does not claim either helper is exclusively storage-owned. The snapshot
selector's two direct calls are rechecked, but tag 194's reachability from a
valid snapshot parse remains unknown. The documented length-limit tag 344 does
not enter this path.

Reviewed current main and existing packets before committing; exact reference
and check outcomes are in `validation.txt`. Catalogue `seed-candidates.json`
is digest-bound and has no inferred address seeds. No inventory/literal-derived
address is used as a function boundary. No prior evidence is edited.

## Evidence

All addresses below are original ELF virtual addresses. Replay authenticates
the whole target, reads actual FDE/CIE/LSDA records, and checks Capstone against
GNU objdump instruction starts over both complete FDEs. `records.json` contains
full-body hashes, exception bytes/rows, selector xrefs, tag-table cell and release
relocation. `instructions.tsv` retains the complete 209-byte child and only the
parent's relevant suffix; the earlier packet already retains its complete body.
No operand normalization or byte transplantation is used.

| Function | Exclusive FDE end | LSDA |
| --- | --- | --- |
| Parent `0x2308120` | `0x23082ff` | `0x20da24` |
| Child `0x2308f50` | `0x2309021` | `0x20dae4` |

The primary signed-relative table entry for tag 194 targets `0x230827c`.
Let **B = *(object+8)**. At B, qword discriminator 0 conditionally releases
pointer B+8 using size B+16 (nonzero only); discriminator 1 calls
`0x2308f50(B+8)` at `0x23082d2`; other discriminators skip nested cleanup.
All normally returning paths release B with size 40 and EDX=0.

The child's first read is a **qword**, not a standalone dword discriminator.
Let **w = *(B+8)** on this parent path. The low two bits are isolated, a
32-bit wrapping subtraction by two is compared unsigned with two, and zero
is tested separately. Exactly `w & 3 == 1` reaches nested cleanup; low tags
0, 2 and 3 return without dereferencing w. This remains true at the 32-bit,
sign-bit and u64 upper boundaries. These raw-word arithmetic tests do not
assert that arbitrary tag-1 words are valid pointers.

On tag 1, let **W = w-1**. The child reads payload P at W and metadata M at
W+8. Metadata[0] is an optional callback, called with RDI=P. Metadata[1]
is the allocation size; zero skips payload release. Metadata[2] is alignment.
The child releases P with that size when nonzero, then releases W with size
24 and EDX=0. W+16 is not read by this helper; its meaning remains unknown.
For the payload, EDX is zero when alignment <= size and alignment <=16,
otherwise the trailing-zero count of alignment. Power-of-two nonzero alignment
is an assumption for interpreting this arithmetic as allocator flags.

### Exception composition

Both LSDAs use omitted LPStart/type table and ULEB128 call-site encoding.
Every retained action value is zero (cleanup). The nonzero landing-pad rows are:

| Protected half-open range | Landing pad | Ownership retained |
| --- | --- | --- |
| `0x2308f8e..0x2308f93` | `0x2308fda` | Conditional P release, then W release of 24 bytes |
| `0x23082d2..0x23082d7` | `0x23082e4` | B release of 40 bytes |

The child callback instruction is `0x2308f91`. Its landing pad saves the
exception pointer in R15, performs the same size/alignment release calculation,
releases W, restores the exception argument and calls `0x63f0a50`
(`_Unwind_Resume@plt`). The parent landing pad saves the exception in R14,
releases B, restores the exception argument and calls the same resume target.
Neither landing pad invokes the nested callback again.

Thus on a callback unwind, the static cleanup chain is **P if sized, W, B**.
A zero-sized P still leaves both W and B owned and released. Normal callback
return and null-callback paths use the same allocation order without unwind.
For child low tags 0/2/3, only B is released by the parent. Parent discriminator
0 instead releases its directly held buffer if sized, followed by B.

The parent's remaining LSDA rows (`0x2308120..0x23082d2` and
`0x23082d7..0x23082ff`) have no local landing pad. The child row after
`0x2308f93` likewise has none. This is a precise local exception-table result,
not proof that arbitrary releases can safely unwind or that tail-called
helpers require no cleanup in their callers. Composition assumes the standard
unwinder transfers the resumed exception to the enclosing protected call and
allocator release does not itself throw.

All seven checked release call/tail sites resolve via `0x64df4a0`, whose
RELATIVE relocation addend is `0x635de30`. The allocator implementation and
concrete callback metadata are not reconstructed. Direct snapshot caller
sites `0x22b7b1e` and `0x22b7b94` both resolve to the parent; the broader
storage/exchange error producers remain outside this packet.

## Reproduce

From repository root:

```sh
python3 -B research/work-items/RE-009-i3910-storage-ownership-box194-unwind/replay.py
(cd research/work-items/RE-009-i3910-storage-ownership-box194-unwind && sha256sum -c MANIFEST.sha256)
```

No-argument replay is deterministic, offline, and writes no tracked files.
It uses the repository's MIT ELF/FDE readers; tools and actual checks are in
`validation.txt`. The optional development `--record` flag writes only this
packet's records/export. The default replay checks those outputs exactly.
`offline.log` retains the original passing output.

Controls: 68 rejected LSDA truncations/single-byte changes, eight half-open
protected-range boundaries, and 268 tagged-word classifications including all
low bytes and high-word boundaries. Corruption tests exercise both parsing and
the exact expected ownership rows; they are not target differential execution.
Two FDE contracts, seven release references, the tag-194 table entry and both
snapshot xrefs are checked from the authenticated binary on every replay.

## Implementation and remaining gaps

Independent Rust implementation and two-build byte comparison: **not yet
implemented/measured**. This closes the bounded exception ownership/data-layout
question, not full snapshot identity, helper validity for arbitrary words, or
whole-node equivalence. Dynamic callback identities, original enum/type names,
allocator/unwinder implementations, outer tags 126/137, and a concrete snapshot
constructor producing tag 194 remain unknown. No gate or registry changes.
Next: identify a valid parser-produced tag-194 object and bind its tagged-word
metadata to a concrete constructor and callback.
