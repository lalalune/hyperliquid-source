# RE-005 #3912: TWAP encoder call relocation closure

Component: action-wire. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout: `1adeb7f91` (full revision and input digests in inputs.json).
Independent MIT comparison code; existing MIT Rust reconstruction reused.
Encoding only: no target execution, emulation, signing, or network protocol work.

## Result and overlap

Six existing compiler comparisons had open call relocations in the
`action-wire-i3912-serializers-rmp0814` catalogue shard. This packet closes
52 PLT32 operands using evidence outside the measured caller. All 3,364
bytes now compare raw-equal, versus 3,185 before placement (+179 bytes).
This is refinement of six existing windows, **zero new coverage extent**.
No shared registry, generated catalogue, implementation or gate is changed.
The catalogue seed record contains no inferred reference-address seeds.

| Encoding | ELF VA half-open extent | Bytes |
| --- | --- | ---: |
| TWAP details | 0x292bc40..0x292bea4 | 612 |
| TWAP trigger | 0x292c3c0..0x292c5bc | 508 |
| TWAP cancel | 0x29ab270..0x29ab4a2 | 562 |
| TWAP details, second writer | 0x3c4baf0..0x3c4bd54 | 612 |
| TWAP trigger, second writer | 0x3c4bfa0..0x3c4c19c | 508 |
| TWAP cancel, third writer | 0x538c870..0x538caa2 | 562 |

Earlier behavioral coverage is in RE-010-node115-twap-action-wire and
RE-005-node115-delayed-action-wire/twap-order-details. The archived compiler
bodies, symbols and relocation records are from
RE-010-i3912-action-serializers-rmp0814, sources 40/41/43/65/66. Those records
already established equal extents and non-relocation bytes. This packet adds
complete operand placement and raw comparison, rather than repeating those
behavioral claims. The older governance name comparisons were already linked;
they were excluded during scope selection.

## Evidence and method

`inputs.json` pins the prior compiler archive, records, build recipe, lockfile,
Rust type/payload sources and ELF/FDE parsers. `comparison.json` retains each
source index, before/after hashes, all call fields, independent witness call
bytes and hashes, callee FDE hashes, and all local branch edges.
`observations.txt` is a compact reproducible raw-instruction excerpt. Addresses
are ELF VAs; these selected text offsets are VA minus 0x1000.

Before reading any selected target body, the checker freezes symbol bindings:

* For each external symbol, choose the two nearest **distinct**, non-selected
  caller FDEs whose archived compiler records include that call's callee size.
  Recheck each witness's complete non-relocation bytes and FDE extent, require
  direct `e8` calls and actual callee FDE sizes, and require both destinations
  to agree. Selection uses addresses and compiler records, not measured bytes.
* Details-to-trigger calls use the unique registered source symbol and trigger
  FDE address. The trigger's complete placed body is itself checked separately.
* Apply only the actual compiler PLT32 relocation: `S + A - P`, with `A=-4`.
  No original operand is copied. No literal, vtable, instruction or padding
  is transplanted. Zeroing the 52 placed fields recovers the archived compiler
  bytes exactly. The final comparison has **no masks**.

The independent witnesses bind string writers to 0x25e8bf0, 0x41c6610 and
0x57cf5d0; integer writers to 0x25e9f10 and 0x57cfd20; marker helpers to
0x25eab50 and 0x3d52310; reserve helpers to 0x231e050, 0x43bd910 and
0x5963a10. Details calls bind to the two trigger bodies above. These are
call-destination identities, not a claim to recursively close those helpers.

All six exact .eh_frame ranges decode completely. Every local branch lands
on an instruction within its range. A CFG walk reaches every decoded
instruction and a return; the final instruction is a backward jump from a
reserve slow path, not necessarily the return. FDE membership alone was not
used as proof of those CFG facts.

Observations include the details option sentinel 0x8000000000000000 and
serializer mode loads at +0x1b. Their high-level interpretation remains the
existing Rust types `Option<TwapTriggerWire>` / `Option<Text>` and the named
versus positional serializer convention. No new semantic domain is inferred.

## Reproduce and validation

Run from the assigned repository root, using Python 3.12.3, capstone 5.0.7,
and the unchanged pinned inputs. The archived bodies were compiler-produced
under the prior packet's rustc 1.95.0, optimization 3, overflow checks and
ThinLTO recipe. **No fresh compiler build or two-build reproducibility claim
is made here**; two static replays reproduce all three outputs byte-for-byte.

```sh
p=research/work-items/RE-005-i3912-action-wire-rebuild-twap-call-closure
python3 "$p/check.py"
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates only this packet's placed.bin, comparison.json and
observations.txt. It still requires all full raw comparisons to pass.

Results: six positive full-body comparisons; 52 destination shifts rejected;
six non-relocation bit flips rejected; six truncated extents rejected;
52 wrong call opcodes and 52 wrong callee sizes rejected through the same
call validator. Exact-extent, instruction boundary and input digest checks
fail closed. `offline.log` preserves both positive replay summaries.

`make doctor verify` passed: 39 imported files, 9,654 existing packet manifests,
70,560 entries (one pre-existing grandfathered row). `make reproduce` passed
both retained artifact inventories. Verbose logs are under work/worker16/.
Final whole-suite/catalogue testing is delegated to the coordinator by the
assignment; neither is claimed here.

## Negative results and remaining gaps

The initial seven-window proposal included cancel 0x46ac020. Its archived
source 108 has an empty compiled callee-size signature, and no qualifying
uint witnesses were available. The strict check rejected that proposal; this
window remains excluded. The first witness implementation also rejected
missing size records (KeyError at offset 106); the final selection explicitly
requires them. An initial terminal-`ret` check failed on the six slow-path
backward jumps; complete local CFG validation replaces that incorrect premise.

Latest-main verification was attempted, but the initial `git pull --ff-only
origin main` ended with `fatal: fetch-pack: invalid index-pack output`.
The subsequent `timeout 45s git fetch origin main` returned 124 without Git
output. These are checkout/network failures, not successful freshness checks.
No push or rebase was performed. Coordinator should check newer-main overlap.

This proof assumes the prior compiler archive/symbol attribution and the
callee-identity transfer from two independent callers. Witness relocation
fields unrelated to the binding remain outside this packet's closure.
Allocator implementation/failure behavior, unwind metadata equivalence,
helper recursion, whole-ELF layout and whole-component identity remain open.
Next: obtain compiled callee-size evidence for source 108, then independently
resolve and compare the withheld 0x46ac020 cancel copy. No gate requested.
