# RE-004 #3908: quantity adapter arithmetic admission

- Component: assets; bounded conversion adapter, not whole-caller source ownership.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `45d8673e24a9a855bc137606445ee40870c75c86`. Initial reference main: `42a0081a4573d2d320bd493baf903daecf3cabcb`; precommit reference in verification.log.
- New authored Rust/Python/docs: MIT. Claim: static arithmetic admission and independent numerical projection. No gate change or full identity claim.

## Missing proof resolved

The earlier `RE-004-i3908-assets-ownership-result-layout` packet explicitly left
pre-tail arithmetic admission unresolved. This packet closes the selected
adapter's product-width, rounding and ratio-admission subgraph, following its
five divide call sites and the success/failure merge. The table/domain and
result-layout packets remain unchanged. Main already has
`RE-004-bole-rate-curve-115` for the separate rate helper; this is not a new
implementation of that helper. `RE-006-node115-join-callee` and
`RE-006-node115-join-helper-element` cover join selection and element access,
not these admission rules. The latest-main README/address search and catalogue
assets scope were consulted. Its seed list is empty and supplies no boundary proof.

Let S=10^14, M=2^64-1, and let the join-selected element's u64 fields be
A=+0x40, B=+0x58, C=+0x78, D=+0x60. Products P=A*B and Q=C*D are full u128.
These are field offsets, not recovered source/business names.

| Stage | Observed rule and original ELF VA |
| --- | --- |
| First displayed quantity | floor(P/S) is present iff high64(P) <= S-1 (`0x2f0f4c2`/`4c5`); this is precisely floor(P/S) <= M |
| Second displayed quantity | floor(Q/S) is present iff Q <= S*2^64-1 (`0x2f0f55d..571`); `cmp M,low64(Q)` cannot borrow, so this is the same high-word bound |
| Ratio numerator | Recompute P after the rate helper; divide, subtract quotient*S, and increment iff remainder != 0 (`0x2f0f6d2..71f`): N=ceil(P/S), including carry to its high word |
| Numerator admission | Reject if high64(N) != 0. The additional `(A==0 && N!=0)` guard is present (`0x2f0f72a..737`), but unreachable for coherent unsigned multiplication and division |
| Denominator admission | Recompute Q and floor(Q/S); reject Q above S*2^64-1, OR the numerator rejection flag (`0x2f0f763..780`) |
| Zero denominator | After those checks, floor(Q/S)==0 yields ratio zero (`0x2f0f782..785`, `7c0`) |
| Nonzero denominator | Compute R=floor(N*S/floor(Q/S)); reject a nonzero quotient high word (`0x2f0f787..7a2`), then cap the fitting u64 R at S (`0x2f0f7c6..7c9`) |
| Failure | Store only outer tag 2 (`0x2f0f7a4`) and return. No numeric payload is promised |

Thus the ratio is **not** an unconditional saturating division. For example,
A=M, B=S, C=1, D=S has a fitting N=M but an overflowing R=M*S, and fails
before the cap. Conversely A=B=C=1, D=S produces ratio S because the numerator
rounds up; replacing that ceiling with the displayed floor would incorrectly
produce zero. D=S-1 instead gives a zero denominator and admitted zero ratio.
A=floor((S*2^64-1)/(S+1)), B=S+1 supplies a concrete product whose displayed
floor fits but whose ceiling overflows; the replay checks that it fails even
with a zero denominator. These synthetic arithmetic fixtures are not user data.

For a stable element across the rate helper, success implies both displayed
product presence words are 1. This is an inference from the rules, not a new
whole-function invariant: helper nonmutation and coherent division are premises.
The separate spot-price presence word remains independent. The admission rules
must not be replaced with the other rate helper's fallback behavior.

## Static evidence and dependency limits

Actual FDE `[0x2f0f3b0,0x2f0f93a)` is 1,418 bytes, with 311 completely decoded
instructions, CIE `0xca6ed8`, FDE `0xda51dc`, no LSDA. `selected.asm` retains
123 original instructions across four explicitly bounded arithmetic ranges in
`replay.py`. Addresses are ELF VAs; these text file offsets are VA-0x1000.
The full body hash, six call records and FDE identity are in observations.json.
No timeout, normalization masks or target execution is involved.

All five selected division sites resolve through relative relocation slot
`0x64dfaf8` to `0x63efec0`; their SysV argument pairs are low/high numerator
in RDI/RSI and low/high denominator in RDX/RCX, quotient in RAX/RDX.
The fourth divide's quotient high word is passed onward as RCX to the final
divide; the preceding Q bound guarantees it is zero. The selected rate call
`0x2f0f6cc` resolves through `0x64e7198` to `0x36a0d80` and takes the element
pointer. This packet resolves relocations but does not newly prove either
helper body, ABI at every other caller, or helper memory effects. Existing `RE-002-node115-u128-division-source` reports a 190/190 unmasked
licensed compiler_builtins match at `0x63efec0`; that source build was consulted,
not rerun here. Arithmetic projection assumes unsigned division at this boundary. Metadata checks,
spot search, joins and diagnostics remain outside this arithmetic subgraph.

## Reproduce and comparison

From repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-i3908-assets-ownership-admission/replay.py
(cd research/work-items/RE-004-i3908-assets-ownership-admission && sha256sum -c MANIFEST.sha256)
```

Requires Python, capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0
(59807616e 2026-04-14); original inspection also used GNU objdump 2.42 with
`-d -M intel --start-address=... --stop-address=...`. Replay authenticates the
ELF, parses actual FDEs, completely decodes the body, compares all selected
instruction bytes/operands and resolves calls. Nine in-memory mutations bypass
the outer digest and change a field, guard, carry, zero branch, quotient-width
branch, failure tag or cap condition; all are rejected by inner checks.
`--record` is explicit evidence regeneration; ordinary replay modifies no
tracked files. Temporary Rust binaries are under ignored work/ and removed.

`admission.rs` is an independent high-level u128 projection, not copied source,
assembly transplantation or an executable target harness. Sequential rustc
builds use `--edition=2024 -C opt-level=0` and `3`, with no dependencies or
invented Cargo graph. Python independently projects the observed word/flag
rules. Both Rust outputs match 24,904 fixtures, six u64 output words each,
covering all six outcome classes (counts and input/output digests in JSON).
Fixtures combine 12^4 boundary values, 72 directed tuples and 4,096 deterministic
LCG tuples. Absent projection payloads are canonicalized to zero solely for
comparison; this does not claim the target initializes absent payloads.
These are model comparisons grounded in static instructions, not target
execution, exhaustive input proof or compiled machine-code identity.

## Verification and remaining gaps

`make doctor verify` and `make reproduce` passed; verbose logs are under work/.
Focused no-argument replay, both Rust builds and nine corruption controls pass;
verification.log records the exact commands and results. Full suite/catalogue
remain coordinator work. Only this new packet is changed; no existing commits,
source, registry, gate or generated files are modified.

Remaining: division and rate-helper closure as part of this adapter, helper
memory effects, coherent metadata/element construction, calling consumers,
complete source ownership, panic/unwind behavior, complete-function execution
and whole-ELF identity. Next trace callers of `0x2f0f3b0` to determine which
consumers distinguish outer failure from an absent spot-price value.
