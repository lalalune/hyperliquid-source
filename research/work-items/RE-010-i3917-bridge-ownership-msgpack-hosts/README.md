# RE-010 #3917: MessagePack event-identifier host ownership

- Component: bridge; Linux x86-64 hl-node #115.
- Target: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- New static observations; inferred roles are identified below. No gate change,
  Rust implementation, behavioral equivalence, or whole-function identity claim.

## Question and overlap

`bridge-event-identifier-115` explicitly left three 1,769-byte hosts unresolved
because its decoder lacked a byte-test opcode. `bridge-event-json-readers-115`
also left these hosts outside its decoded scope. The catalogue already registers all three as dependency-owned
`rmp-serde 1.3.0 Deserializer::any_inner` bodies in the
`RE-002-node115-rmp-serde-any-inner-census`, with later shared-reference and
cleanup-call placement in `RE-002-node115-rmp-inner-shared-link` and
`RE-002-node115-rmp-inner-fields`. That provenance and the generic marker tables
are prior results, not new reconstruction credit. The unresolved bridge-specific
question is the callers' variant binding and their use of these visitor instances.
`research/catalogue/seed-candidates.json` has no inferred reference-address seeds.
The known identifier-pair and JSON readers were excluded from this work.

This packet resolves the hosts' **MessagePack marker-to-event-name handoff and
six direct caller edges and 36 caller variant arms**, rather than treating them as opaque payload decoders.
It uses Capstone locally in this packet; no shared decoder or prior evidence is
changed. Only this directory is authored.

## Observations

All addresses are original ELF virtual addresses. Section mappings are checked
before reading, and FDE records are parsed from `.eh_frame`, not inferred from
adjacent starts. Each range has an LSDA and 454 completely decoded instructions:

| Host range (exclusive end) | Byte visitor | String visitor |
|---|---|---|
| `0x1a8b7e0..0x1a8bec9` | `0x28641d0` | `0x2864d00` |
| `0x3204ab0..0x3205199` | `0x4445a30` | `0x4446560` |
| `0x4af2d60..0x4af3449` | `0x5ae4080` | `0x5ae4620` |

`observations.json` preserves body hashes, FDE/LSDA addresses, direct callees,
RIP-relative references, all 83 direct CFG edges per host, table targets and
normalization masks. `selected-instructions.tsv` preserves compact original
instruction bytes at the dispatch, slice/visitor handoff and caller sites.

1. The host consumes the cached marker at reader `+0x20/+0x21`, resetting the
   cache discriminant to 1. Otherwise it consumes a byte from pointer `+0x10`,
   remaining length `+0x18`. Fresh positive fixints and negative fixints reach
   the common indirect scalar helper at host `+0xa2`; fixmap, fixarray and fixstr
   reach `+0xfb`, `+0x15b`, and `+0x25e`, respectively.
2. The 225-entry cached-marker table and 18-entry extension table have identical
   host-relative targets in all three copies. The 32 extended wire markers
   `0xc0..0xdf` are checked against an independently enumerated partition:
   binary C4/C5/C6; strings D9/DA/DB; arrays DC/DD; maps DE/DF; C1 error;
   extensions C7/C8/C9/D4..D8; remaining scalars. These are **96 table checks**,
   not 96 executions or successful decode cases.
3. Binary slice handling tests the caller's `dl` at `+0x410`. Nonzero reaches
   the byte-name visitor at `+0x421`; zero reaches the separate helper at
   `+0x5de`. The latter helper's semantics remain unresolved. Length subtraction
   precedes pointer/remaining updates; insufficient payload reaches `+0x462`
   and stores error tag 1 and word `0x2500000003` without advancing the payload.
4. String slices call the shared slot `0x64dfca8` at `+0x494`. Its result tag 1
   routes to the byte-name visitor (`+0x4ab`); the other arm passes returned
   pointer/length to the string visitor (`+0x4d6`). In the former arm, visitor
   tag 9 returns the name index; another visitor tag is replaced by tag 7 with
   the saved validation error, then the visitor error is dropped at `+0x544`.
   The interpretation of the shared helper as UTF-8 validation is inferred
   from this pointer/error routing; its body is not proved here.
5. A complete executable-section `call rel32` scan found six call sites and no
   rejected byte lookalikes. Each site was independently checked as an
   instruction boundary by decoding its containing FDE from the entry. All
   six immediately set `edx = 1` and inspect output tag 9 after the call:

| Host | Caller FDE entries | Call sites |
|---|---|---|
| `0x1a8b7e0` | `0x17b2160`, `0x2860910` | `0x17b229b`, `0x2860927` |
| `0x3204ab0` | `0x2f3e1b0`, `0x443f030` | `0x2f3e27e`, `0x443f047` |
| `0x4af2d60` | `0x478e610`, `0x5ae1a80` | `0x478e74b`, `0x5ae1a97` |

Each caller's six-entry variant table is followed through its bounded CFG to
its success stores: index `n` reaches exactly one word store `9 | (n << 8)`,
for all 36 arms. The 789-byte callers at `0x2860910`, `0x443f030`, and
`0x5ae1a80` additionally compare the consumed suffix with `0xc0` (nil) and
branch away on inequality immediately before success, in every arm (18 checks).
The three other callers' table arms store the tag/index directly. Table VAs,
arm entries, success-store addresses and visited CFG sizes are retained in
`observations.json`; compact original suffix-guard bytes are also retained.
This separates identifier selection from the unit-variant suffix check owned
by the caller. It does not prove all wrapper preconditions or error behavior.

Thus these observed callers select the borrowed byte-name handoff for binary
identifiers. The host returns the name visitor's tag/index; further enum-wrapper
handling belongs to the callers. Mapping these caller bodies to an entire
request/payload type is still open. The six event-name ownership labels inherit
only the visitor identities established in `bridge-event-name-codec-115`.

## Comparison, controls and replay

From the repository root in `/home/user/jobs/6`:

```sh
python3 research/work-items/RE-010-i3917-bridge-ownership-msgpack-hosts/check.py
(cd research/work-items/RE-010-i3917-bridge-ownership-msgpack-hosts && sha256sum -c MANIFEST.sha256)
```

Python 3, Capstone 5.0.7 and the repository's standard-library ELF/FDE readers
are required. `--record` regenerates the two evidence files; normal replay
recomputes and compares them exactly. No target instructions are executed or
emulated, and no network, allocator, parser or error helper is invoked.

All three 1,769-byte bodies agree after masking 31 explicitly listed 4-byte
external call/RIP displacements per body (124 bytes). Internal branches and
ordinary immediates are unmasked. This is **structural sibling comparison**,
not reconstruction: masked operands' actual targets are retained, but their
callee/data equivalence is not assumed. Relative tables independently agree.

Checks pass: 3 full linear decodes (5,307 bytes), 96 marker partition checks,
36 caller variant bindings, 18 nil-suffix guards,
18 structural mutation controls (7 unmasked code-byte changes and 11 table
changes including boundary indices), 6 non-entry/end boundary controls, and
one wrong-digest control. These controls test the structural comparator, not
observable behavior. `offline.log` is the original successful replay output.

`make -j2 doctor verify` and `make -j2 reproduce` passed; verbose logs remain in
`work/worker31/`. Their hashes and final output are in `verification.txt`.
Doctor reports unavailable Ghidra and Rust 1.94.1; neither is needed here.
Rust 1.95.0 is available; no build was required. Initial replay exposed a
Python tuple-versus-JSON-list comparison error (`ValueError: record replay`);
the mask representation was changed to lists and exact replay then passed.
No target mismatch was suppressed.

Freshness attempts: the initial `git pull --ff-only origin main` and the later
`git fetch origin main` failed with `fatal: fetch-pack: invalid index-pack
output`; a bounded pull attempt also timed out (124). HEAD and the existing
origin/main both remained the source revision above. Latest upstream overlap
could not be certified. No push or remote GitHub mutation was performed.

## Remaining gaps

No Rust comparison, full error-helper closure, allocation/cleanup execution,
LSDA semantic decode, tail-call/indirect incoming-xref census, or arbitrary
cached-marker validity proof. Linear instruction completeness is not path
coverage; 83 direct edges do not include exception edges. The external calls,
relocations and data targets remain separate from sibling byte agreement.
No BridgeRequest payload decoder or full bridge identity is claimed.

Next bounded question: prove the caller wrappers' entry preconditions, error
paths and incoming owners to connect these unit-event variants to complete
request/event field layouts. The 36 success-arm bindings are now established.
