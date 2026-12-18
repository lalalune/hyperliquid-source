# RE-001 #3929 w14n15: preserve the serialize-census collision; recover a profile-string serializer

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d5b5674f36e497e62eba497860bcba06577a1536` (available coordinator/w14).
Component: action-wire, first-party serialization (one of the affected census's
10 component allocations). New scope: ELF VA `0x2699d20..0x2699e37`, 279 bytes.
No implementation, registry, test, generated file, or prior packet is modified.
This is static function recovery, not source or binary equivalence.

## Blocker and decision

The requested isolated regression reproduces with three passing tests, one failure
and one error. `regression-before.txt` retains the full output, with the checkout
prefix replaced by `<ROOT>`. The CLI error and in-process assertion arise from
the same actual overlap. At `0x269b490..0x269b61a`, the original census and
RE-002-i3929-p12-vote-action-pretty-json both claim a complete 394-byte function.
`collision.json` preserves their exact focused records. Both source-body hashes
are `cfbf49d47d0d1783019fe0c7db80b00615a49bf5630e0ed6cd487237d28eda21`.
Their relocation-qualified comparisons against the authenticated target pass.
The original record anchors borrow, repay, supply, withdraw; the newer record
names BoleOperation. This is not a tool failure or a mismatched release.

Removing this conflict requires a canonical ownership decision or changing the
old packet's admission policy. Neither is a narrow test fix that preserves its
stated zero-sibling-overlap requirement. Therefore the test remains unchanged and
failing. No exception, skipped test, changed expected total, registry hash refresh,
or weakened safety check is introduced. The fallback is a distinct function.

The old census scans only inline registry windows. The replay separately loads
all current registry shards with `load_registry`, and also scans the old census's
sibling records/census interval surface. Initial candidates `0x28cce10`,
`0x291d610`, `0x291d8a0`, `0x46d9020`, `0x46d95c0`, `0x538c2c0`,
`0x53d1ee0`, and `0x53d2a50` were rejected because fp-action-wire.json owns them.
The first sibling `0x2699aa0` was rejected as already semantically described in
RE-005-node115-validator-wire and cited by src/action-wire/src/user/nested.rs.

## New observations

`function.asm` is the full GNU disassembly (trailing whitespace removed; no instruction or byte normalization). `observations.json`
contains every decoded instruction, every explicit branch, call and RIP-relative
operand, target body hash, three caller edges and four dynamic relocation slots.
Pyelftools independently reads the actual `.eh_frame` FDE; Capstone checks complete
instruction coverage and internal branch destinations. Addresses are ELF VAs;
section mapping, rather than assuming VA equals file offset, retrieves bytes.

* The function preserves the output pointer from RDI, input from RSI and writer
  from RDX. It copies eight input bytes at offset 0 to stack offset 0, then two
  20-byte regions at input offsets 8 and 28 to stack offsets 32 and 64. It reads
  exactly 48 input bytes, not a pointer-bearing 48-byte container.
* Three formatting arguments occupy stack offsets 96..143. The first callback
  comes through slot `0x64e61c0 -> 0x44e61c0`; both 20-byte arguments use
  `0x64e61c8 -> 0x4301af0`. The template at `0x447160` begins
  `c0 01 2d c0 01 2d c0 00`: two hyphen separators, three substitutions.
  Call `0x2699da9` uses slot `0x64df6e8 -> 0x141e3a0` to produce an owned
  formatted value at stack offsets 8 (capacity), 16 (pointer), 24 (length).
* Call `0x2699dbf` passes writer, resulting pointer and length to `0x25e8bf0`.
  Current registry entry `node115-w20-rmp-serde-a-25e8bf0` identifies that helper
  as rmp 0.8.14 `encode::str::write_str`. Unlike the already-described sibling
  at `0x2699aa0`, this function calls `0x25e8bf0`, not `0x25e8750`.
* After that call, RAX == 2 is the success condition. Success writes
  `0x8000000000000004` to output offset 0; failure writes
  `0x8000000000000000` there and copies RAX/RDX to output offsets 8/16.
  No claim is made that untouched success payload words are initialized.
* Both ordinary result paths test capacity at stack offset 8. Zero capacity
  skips release; nonzero capacity calls slot `0x64df4a0 -> 0x635de30` with
  pointer, capacity, and EDX=0, then returns the original output pointer.
* The trailing cold block `0x2699e17` preserves RAX, conditionally performs the
  same release, and calls `0x63f0a50` (`_Unwind_Resume@plt`). Its instructions are
  fully decoded; the LSDA-to-landing-pad edge is not recovered here.
* Instruction-boundary-checked direct callers are `0x220a8cb` in
  `0x220a740..0x220a9db`, and `0x220b6ab`, `0x220b6db` in
  `0x220b550..0x220b7eb`. The first complete caller is retained in `caller.asm`.

## Inferences, ownership and prior evidence

The 8+20+20 layout, common formatter slots and template support the descriptive
name “profile-string serializer,” linked to the known sibling's u64/two-address
format. The exact Rust type name and roles of the two addresses remain unknown.
Only the 279-byte adapter is newly recovered; dependency helper bodies are not
claimed or counted. Input typing and textual number/address formatting remain
inferences from sibling evidence and callbacks, rather than a new proof of the
callbacks themselves.

Focused address searches found existing FDE/residual ledgers, twin-class and
call-closure inventories, and helper comparison references. These are acknowledged
as leads, not new functions. None supplies this packet's complete adapter CFG,
result-tag/cleanup analysis or current ownership checks. The no-overlap claim is
bounded to current materialized node115 registry windows and committed sibling
records.json/census.json interval conventions, not every arbitrary narrative or
TSV in the repository. Existing twin classification is not an equivalence claim.

## Replay and controls

Run from repository root, with installed Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-001-i3929-w14n15-profile-string/replay.py
python3 -B tools/run_tests.py tests --only test_first_party_serialize_census_115.py
make verify
```

The replay takes no arguments and uses no historical Git objects, network,
external services, target execution, or absolute checkout paths. It authenticates
the ELF, complete function/FDE, instructions, branch targets, relocation slots,
format bytes, callers, both old focused collision rows and their source/target
comparisons. Seven negative controls reject target mutation, writer-call mutation,
result-compare mutation, error-branch mutation, cleanup-call mutation, injected
partial ownership, and a truncated FDE; adjacent intervals are accepted. The four
instruction controls run structural verification without relying on target or
body digests to reject them. No source or target bytes are transplanted into an
implementation.

Focused raw evidence commands (repository root):

```sh
objdump -d --start-address=0x2699d20 --stop-address=0x2699e37 artifacts/node/115/hl-node
objdump -d --start-address=0x220a740 --stop-address=0x220a9db artifacts/node/115/hl-node
rg -l -i '2699d20|40475936' research src tests
```

Setup commands were `make doctor verify`, `make index`, and
`python3 -B tools/fde_extents.py --release 115`; generated index is ignored under
work/. Focused exploratory disassembly and RIP-relative literal xref queries
preceded selection. The seed catalogue contains no inferred reference-address
seeds. Tool versions and base identity are in tools.json. Verification output is
retained in validation.txt and regression-after.txt. Full tests are left to the
coordinator, per assignment.

## Remaining gaps

No new Rust implementation/build comparison, behavior execution, helper closure,
full codec proof, malformed-input contract or whole-node equivalence is claimed.
The 4-way enum dispatch's invalid-tag behavior is not assessed. The census
regression intentionally remains failing; ownership reconciliation is still
needed. No full-scope gate changes. Next bounded question: establish the LSDA
landing-pad edges and close the two formatting callback semantics for this
specific adapter without borrowing the sibling's behavior as proof.
