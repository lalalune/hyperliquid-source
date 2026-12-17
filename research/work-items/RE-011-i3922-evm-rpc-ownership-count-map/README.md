# RE-011 / #3922: block-count named-request visitor ownership

- Component: evm-rpc. Target: Linux x86-64 hl-node #115,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Inspected checkout/reference revision: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Final main revision checked for overlap: `a3b36188d87ce1d2586de20425b261b58850664f`.
- Static observations and explicitly limited semantic inferences; no target execution.
- New question: which concrete named-request visitors belong to the two block-count
  methods, and what distinguishes their required keys from sibling RPC requests?
  No implementation or identity credit and no gate changes.

## Before / after and overlap

Batch 4 already binds method registrations to request polls. Batch 7 binds those
polls to object-decoder wrappers and positional readers but leaves decoders open.
The store-block-tx-count and async-rpc-polls packets already cover count routing
below the handler; repeating those comparisons would add no proof. This packet
extends the named-parameter edge through the wrappers into six actual visitor
FDEs and resolves the count visitors' key/duplicate/unknown-field control flow.
The empty seed catalogue supplies no inferred address seeds. Existing mapped
inventory and closure are context, not ownership proof.

## Observations

All addresses are original ELF VAs, not rebased analysis addresses. The replay
uses actual decoded `.eh_frame` records (including CIE, FDE and LSDA addresses),
not next-unwind-start estimates. `observations.json` stores complete FDE extents
and SHA-256s, six checked poll callsites, and compact original instruction bytes.
Each wrapper has a direct call at offset `+0x49` to the visitor below.

| Request | Poll | Object wrapper | Visitor |
| --- | --- | --- | --- |
| eth_getBlockTransactionCountByHash | 0x2d03c50 | 0x1d75110 | 0x1ec4460 |
| eth_getBlockTransactionCountByNumber | 0x2d0a2e0 | 0x1d73b60 | 0x1f92200 |
| eth_getSystemTxsByBlockNumber | 0x2d05000 | 0x1d735d0 | 0x1e94260 |
| eth_getSystemTxsByBlockHash | 0x2d0dfd0 | 0x1d75000 | 0x1e6e3c0 |
| eth_getTransactionReceipt | 0x2d09990 | 0x1d73da0 | 0x1f16510 |
| eth_getTransactionByHash | 0x2d0b590 | 0x1d733a0 | 0x1e74760 |

These are distinct visitor-containing request deserializers. “Visitor” here is a
descriptive label for the inlined map/sequence logic, not a recovered symbol. Sharing a positional decoder (`0x2d10a60` for the
number requests, `0x2d0fc60` for the hash requests, established in batch 7) does
not establish shared named-request visitor ownership. Method names inherit batch
4/7's registration evidence; this packet rechecks the original direct call edges.

The number visitor is 1526 bytes, `0x1f92200..0x1f927f6`:

- `0x1f92420..0x1f9243c` requires length 6, XORs the first four bytes with
  `0x626d756e` and the last two with `0x7265`, then tests their combined result.
  Only the decoded key `number` reaches `0x1f924d5`.
- `r12 == 6` means no successful field value yet. The matching-key guard at
  `0x1f924d5` branches to `0x1f92704` if a value has already been read. This
  occurs before consuming a second value. Both the missing and duplicate arms
  reference `number` at `0x5d3c71`; their formatting inputs contain `missing
  field` and `duplicate field` at `0x4325c4` and `0x43351a` respectively.
- The value is read by `0x26e9e00` at `0x1f92546`. Its output tag is retained
  in `r12`; tag 6 takes the error path. End of map at `0x1f925bd` returns the
  retained successful value or takes the missing-field arm if still 6.
- A nonmatching key follows the colon scan to `0x1d75560` at `0x1f924aa`.
  A zero return continues with the next-key helper `0x1db9350` and loops;
  it does not update the retained field. Interpreted as ignoring an unknown
  field's value; complete grammar/recursive behavior of that helper is open.
- A sequence arm also calls the same typed value reader at `0x1f9238c`.
  This does not mean the RPC poll sends arrays here: the poll chooses this
  wrapper only for an object-leading parameter buffer (batch 7).

The hash visitor is 1813 bytes, `0x1ec4460..0x1ec4b75`:

- `0x1ec46a0..0x1ec46ae` requires length 4 and little-endian word
  `0x68736168`, exactly `hash`. The matching branch reaches `0x1ec4744`.
- Presence is a separate byte at stack `+0x2c`; value 1 at that guard branches
  to `0x1ec4a75` before reading the second value. The successful value helper
  is `0x298e150` at `0x1ec47b5`, unlike the number reader.
- Unknown keys reach the same `0x1d75560` helper at `0x1ec471a`.
  Key names such as `blockHash`, `blockNumber`, case variants, prefixes and
  appended bytes therefore do not select these fields.

These key checks operate on the already decoded key buffer. They do not imply
that escaped JSON spellings are rejected, nor establish malformed JSON behavior.
The visitor names, Rust type names and dependency ownership cannot be inferred
from adjacency or identical function sizes.

## Reproduce and controls

Run from the repository root on Linux with Python 3.12, Capstone (version recorded
in observations), and the repository's `tools/{elf_index,fde_extents}.py`:

```sh
p=research/work-items/RE-011-i3922-evm-rpc-ownership-count-map
python3 -B "$p/replay.py" --check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay authenticates the whole target, decodes exact FDE extents, verifies
complete linear decoding of each wrapper/visitor FDE, checks 26 CFG anchors,
checks error-field data, and compares the resulting observations with the saved
record. Completeness here means all bytes decode, not complete reachable-CFG or
exception-path recovery. There are no operand normalization masks.

Two key predicates have positive controls and 2580 rejection controls: every
single-byte substitution, all shorter prefixes, an appended NUL, substitution
of sibling wrappers, shifted callsites and mutated rel32 operands. These are
static edge/predicate checks, not execution of target machine code or end-to-end
JSON tests. One initial replay failed because the shifted-call control could
produce no instruction; it was corrected to treat that as rejection and rerun.

## Validation and limits

See `validation.txt` for exact results and failures. `make doctor verify` passed;
its first 60-second attempt was terminated during packet verification and a
600-second retry completed. Full suite/catalogue are coordinator-owned.
Initial `git pull`/`fetch origin main` attempts failed or timed out. A final fetch
and fast-forward pull succeeded; README searches on that main found no references
to the two count visitors or the sibling number visitor. No source, registry, generated file or prior
packet is edited.

No independently compiled Rust comparison is attempted here. Six ownership
chains and the two count-key paths are the measured denominator, not the RPC
component. Shared helper bodies, error formatting closure, escaped-key and full
value grammar, positional semantics, linked relocation/data/vtable closure,
unwinding behavior and whole-node identity remain open. The next concrete task
is a licensed Serde/Rust comparison of these two named parameter visitor FDEs,
using the distinct helper and state layouts proved here.
