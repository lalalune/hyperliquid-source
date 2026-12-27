# RE-010 #3924 · Liquidate selector reconstruction

This packet covers Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
and the action-dispatch component. It extends the
[three-selector analysis](../RE-010-i3924-ad23-liquidgroup/README.md).
All addresses are virtual addresses in the authenticated ELF. No captured
code was executed.

## Observed entry and result

The static router FDE at `0x2bdb920` uses the signed switch table at
`0x60a1f0`. Only arm 10 enters its block at `+0x8e`, which advances RSI by
eight and calls the central selector at `+0x95`. The selector occupies
`0x262bc00..0x262c27b` with the end excluded. Its caller, arm and business
error tags support action-dispatch ownership. Its source location alone
identifies Rust B-tree code. The inventory at `3ec973d625` lists the
selector as open.

| Complete FDE | Raw equal | Outside 11 RELA fields | After checked placement |
| --- | ---: | ---: | ---: |
| Central `0x262bc00` | 1,617 / 1,659 | 1,615 / 1,615 | 1,659 / 1,659 |

The [earlier build](../RE-010-i3924-ad23-liquidgroup/groups.rs) differed
in 219 non-relocation bytes. The new [Rust projection](groups.rs) uses
a separate previous-row slot and a value projection on an infallible
iterator result. This source shape makes rustc use the same cursor registers
and reload the previous-row slot at `+0x2d1`. The shape is a reconstruction
choice. It does not establish the original source types or iterator spelling.

A length above 10,000 returns tag `0x158`. The target may copy eight bytes
at output + 8 from a stack slot never initialized by this call. The
reconstruction carries `MaybeUninit<*const ()>` and never reads its contents
as initialized. The first accepted row sets that slot to the address of
its B-tree set. Eligible assets contribute the canonical perpetual number
divided by 10,000, with deduplication by B-tree insertion. A spot result
returns `0x174`. The earlier packet retains the inputs, ordered classifier
calls, observed outputs, router traces and mutation results.

## What the comparison verifies

[records.json](records.json) preserves the original target, linked selector,
compiler fields, frames, helper results and failed compiler control.
[rebuilt.hex](rebuilt.hex) contains the original Rust object function before
placement. The [registry shard](../../byte-windows/action-dispatch-ad23-liquidgroup-selectors.json)
claims only the complete selector. It uses four-byte PC32, PLT32 and
GOTPCREL fields with addend −4 from rustc, each independently checked
against the destination and the linked symbol. The placed comparison binds
those operands to the checked target addresses. Raw equality is recorded
separately.

| Field offsets | Target destination |
| --- | --- |
| 104, 1144 | Classifier slot `0x64e5b38` → `0x46aac00` |
| 665 | Tree next `0x23876e0` |
| 784, 1530 | Vacant insertion `0x26d59a0` |
| 1476, 1639 | B-tree drop `0x24722c0` |
| 1616 | Location `0x642fbc0` for `navigate.rs` line 534, column 47 |
| 1622 | Unwrap failure slot `0x64df830` → `0x1680c10` |
| 1647 | PLT `0x63f0a50` → jump slot `0x64ee178` for `_Unwind_Resume` |
| 1653 | Panic during cleanup slot `0x64df4c0` → `0x1680cab` |

The selector has the only qualifying body among three authenticated FDEs
of this size. A linked build and a separate object build agree. The CIE,
untrimmed CFA program, personality, LSDA, types, call sites and filters
agree between object, link and node. Controls reject mutations at all
1,659 byte positions, 77 field changes, 11 omissions and a 1,675-byte
build with the default PHI setting.

The verifier rebuilds the classifier using the repository's B19 harness
with two local changes. It preserves the opaque error slot and passes the
metadata reference intact through the harness's existing spot-lookup
boundary. Passing only the spot count there allows ThinLTO to narrow
the argument. This produces a 565-byte classifier in a negative build
whose selector still matches. Preserving the reference yields a 558-byte
classifier and a match outside its own relocations. The actual spot lookup
remains a stub. The tree iterator, vacant insertion, unwrap failure and
panic-in-cleanup helper also match outside their fields with equal frames.
The 730-byte drop differs at 14 bytes and in CFA padding. No helper is
registered here.

The verifier repeats 213 direct selector traces and 426 calls through the
three routers. It compares 71 central Rust replay cases with the static
machine output. This covers both request forms, the real small and large
map representations, the two 10,000-element limits, cancellation after a
classifier error, group ordering and deduplication. It catches five central
behavior mutations, nine router mutations and 43 selector destination
mutations. The static trace and the Rust replay use the same documented
spot-lookup fixtures as the previous packet. The auxiliary bytes
of the Rust error are opaque to the replay.

## Reproduction

Run at the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The release build uses the existing
locked offline jemallocator dependency, err and classifier harness, real
L1Map source and Rust standard library. The selector uses edition 2024,
16 codegen units, optimization level 3, overflow checks, ThinLTO,
`-Cllvm-args=-phi-node-folding-threshold=0` and
`-Cllvm-args=--inline-threshold=220`. These settings reproduce the body.
The original build configuration remains unknown.

```sh
p=research/work-items/RE-010-i3924-ad23-liquidgroup-selectors
mkdir -p work/liquidgroup
export CARGO_TARGET_DIR="$PWD/work/liquidgroup/target"
python3 -B "$p/verify.py" >work/liquidgroup/repeat.log
cmp "$p/offline.log" work/liquidgroup/repeat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--out work/liquidgroup/regenerated` writes a fresh comparison, object
hex and shard for inspection. The verifier accepts the two pinned map and
byte-comparison revisions from `7f21f18d2f` and `3ec973d625`.
The latter adds two unused map methods, `clear` and `pop_first`.
[offline.log](offline.log) records the checks. No full-node, transitive
helper, whole-ELF or source identity follows from a selector match.
The timed and recording selectors remain open in this packet.

The integrated replay uses the input digest of the rebuilt
[prior traces](../RE-010-i3924-ad23-liquidgroup/evidence.json) on
`3ec973d625a1aced38545d4d46000651ed099323`. The only change in that file
is the pinned map source hash. The 213 traces are unchanged. The original
log identifies the earlier comparator run.

## Integrated replay

[Linux rebuild](linux-3ec.log) on
`3ec973d625a1aced38545d4d46000651ed099323`.
The integrated run records a different link layout for the independent
fixture and its negative control. The linker places their symbols at
different addresses. The verifier checks each linked field, including
the underlying symbol and GOT destinations. The ELF object bytes, target
bytes, complete field list, frames, placement and replay checks are unchanged.
The hashes above the rebuild output refer to the integrated records before
and after relinking the fixture.
