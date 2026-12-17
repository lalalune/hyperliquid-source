# RE-005 #3912: DelayedAction decoder ownership and optional-field state

Component: **action-wire**. Target: Linux x86-64 hl-node **#115**, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial source/reference checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Final inspected local HEAD: `8409173c6cb66551396240d752e8c47772b1df9b`.
Static inspection only; no captured code was executed or emulated.
No reconstruction gate, byte-identity credit, source implementation or registry change.

## Newly resolved ownership

The delayed-action writer packet establishes the emitted layout but explicitly leaves
node input error paths open. The mapped inventory names the expecting formatters and
some field/ID visitors, not these envelope readers. The seed catalogue has no inferred
address seeds. README searches found no prior ownership packet for the four decoder/
vector entries below. The merged `RE-005-i3912-action-enum-calls` packet concerns five
**writer** dispatchers; none is reimplemented or credited here.

Two separately instantiated JSON vector-reader chains reach concrete envelope readers:

| Direct caller site / owning FDE | Vector reader FDE | Element call | Envelope decoder FDE |
| --- | --- | --- | --- |
| `0x1e3d7c2` / `0x1e3d700` | `0x2675fd0..0x2676200` | `0x2676091` | `0x1f5ab90..0x1f5c340` |
| `0x3fbe2d2` / `0x3fbe210` | `0x38aeb70..0x38aeda0` | `0x38aec31` | `0x3fd7b40..0x3fd9318` |

These are all four direct E8 edges to the four selected entries in `.text`, after
validating each candidate by disassembly from its indexed FDE start. Register-indirect
and relocation-mediated callers are not a complete census here. Ownership follows
**both** the calls with `DelayedAction`, length 13, field count 6 and relocation-backed
field tables (`0x643b200`, `0x64765e8`), not mere formatter proximity.
Both field tables resolve to `user, action, id, is_frontend, expires_after, broadcaster`.

At `0x26760a0`, element result tag 2 takes the error branch. Otherwise the adapter
copies the complete `0x148`-byte record into a vector (stride at `0x2676030`). The
normal error path visits previously collected elements at that stride, calls
`0x2309b80` with each element's action field at +0x10, and releases the allocation.
The final vector error niche is `0x8000000000000000`. Helper internals and unwinding
closure are not established by this packet.

## First decoder: map discrimination and native projection

The first decoder selects `[` versus `{` at `0x1f5ac21..0x1f5ac33`. Its map path
subtracts two from the key length, bounds the result by 11, and uses the signed-i32
switch at `0x5d1a60`. All 12 targets are validated instruction starts in the same FDE.
The same-length `is_frontend` and `broadcaster` comparisons share a switch arm.

| Key | Length / branch entry | Child call site → target | Local seen-state / duplicate branch |
| --- | --- | --- | --- |
| `id` | 2 / `0x1f5ad41` | `0x1f5b152` → `0x1e5d850` | +0x38 == 0; duplicate → `0x1f5bfc4` |
| `user` | 4 / `0x1f5ae1b` | `0x1f5b1ec` → `0x1e3e180` (20-byte destination) | +0x40 bit 0 clear; duplicate → `0x1f5bf6e` |
| `action` | 6 / `0x1f5ada4` | `0x1f5affa` → `0x2bd34f0` | +0x4b0 == 0xe2; duplicate → `0x1f5bebf` |
| `is_frontend` | 11 / `0x1f5ae7e` | `0x1f5b26b` → `0x1e3e5e0` | +0x28 == 2; duplicate → `0x1f5c070` |
| `broadcaster` | 11 / second comparison `0x1f5aea8` | `0x1f5b2ff` → `0x22ec630` | +0x1e0 == 2; duplicate → `0x1f5c0c6` |
| `expires_after` | 13 / `0x1f5af2c` | `0x1f5b2b1` → `0x22a3220` | +0x30 == 2; duplicate → `0x1f5c01a` |

Offsets in the last column are stack locals, **not** native fields. Other lengths
and spelling mismatches take `0x1f5af60`, whose value-skip helper call is
`0x1f5afca → 0x1d75560`; a zero result resumes the key loop. Numeric bounds,
escaped-key decoding and helper error text remain unproved here.

The completed-record assembly at `0x1f5bc97..0x1f5bd93` places expiry tag/value at
native +0/+8, action at +0x10 (0xf0 bytes), ID at +0x100/+0x108, user at +0x110,
frontend at +0x124 and broadcaster selector at +0x125. It then copies the resulting
0x148-byte record through the return slot. This independently connects the decoder
projection to the established writer layout; it is not a Rust ABI guarantee.

Expiry has three distinct local states: unseen **2**, explicit null **0**, present
nonnull scalar **1**. `0x22a3220..0x22a3345` checks the four bytes of `null` and returns
0; its scalar-helper route maps the low result bit to 1 or 2. The envelope treats 2
as an error after that call. At map completion `0x1f5bc97..0x1f5bca7`, unseen 2
becomes native absent 0. Since the duplicate guard accepts only unseen 2, a previous
explicit null still counts as a seen field. Missing expiry and explicit null
converge to the same absence tag (the absent payload word is unspecified), while a successful nonnull zero keeps tag 1.
The scalar helper's numeric-domain validation remains outside scope.

## Negative ownership boundary

`0x58cef40..0x58cf0e0` also references a `DelayedAction` expecting vtable, but is
**not** evidence of a successful nonempty envelope decoder. Its null/empty byte
sequence branches go to the empty-vector return at `0x58cf083`; a nonempty sequence
uses the first byte as an unexpected scalar and constructs an error through
`0x4892290`, using vtable `0x649a958` (+24 → `0x4d9c800`). There is no per-element
success loop. This counterexample prevents attributing every expecting-xref as a
working envelope reader. Exact Rust generic names and caller contexts remain inferred.

## Replay and limits

From `/home/user/jobs/3` on the authorized Linux build checkout:

```sh
python3 -B research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/check.py
(cd research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope && sha256sum -c MANIFEST.sha256)
```

`observations.json` contains full-body SHA-256 pins for eight FDEs, ELF VAs/file
offsets, compact selected original bytes/disassembly, field tables, key-switch raw
bytes and call edges. The checker verifies `.eh_frame` extents against the unwind
header, requires instruction-aligned selected ranges, re-derives records, and compares
them exactly. No address masks or normalized comparisons are used. `--write` is
explicit regeneration only. GNU objdump 2.42 supplied the initial disassembly;
replay uses Python 3.12.3 and Capstone 5.0.7 plus repository FDE/ELF parsers.

Controls reject key-table, field-length, field-spelling and formatter-relocation
mutations without relying on the global digest gate. An owner opcode mutation fails
the body hash; shifted FDE starts and the exclusive FDE end are checked. These are
static evidence controls, **not input differential tests**. Rust rebuilding, complete
helper semantics, MessagePack envelope ownership, the second decoder's internal
field behavior, all indirect callers and full identity remain unmeasured.

`validation.txt` records exact checks and failures. `make -j2 doctor verify` and
`make -j2 reproduce` passed, with full verbose logs under `work/worker15/`.
The initial `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output`; two bounded fetch attempts exited
124. A subsequent read found HEAD and origin/main at `8409173c6cb66551396240d752e8c47772b1df9b`;
the intervening file list and README ownership searches were checked without overlap.
The failed commands are retained rather than presented as successful synchronization.
The final `timeout 45 git fetch origin main` succeeded, yielding
`55f8b548f8d71afa0c7d58ad8c2fdf5098bb1cd9`. Its intervening packet diff contained
none of the selected decoder addresses or `DelayedAction`; no overlap was found.
No push or rebase was attempted. Coordinator full-suite/catalogue review remains.
Next question: bind the corresponding MessagePack envelope decoder with the same
schema/caller/result evidence, then compare its missing-field behavior.
