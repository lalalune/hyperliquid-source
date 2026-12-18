# RE-005 #3912 · Owned EvmRawTx and borrowLend serializers

Component `action-wire`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 6fd3fbc9c1, specifically the RE-005-i3912-owned-send,
owned-gov and tagged-order-arms packets. Can one driver reproduce both
the wrapped byte argument and the optional amount branch in 0x36b3f80?
Static analysis only.

## Observations

All addresses are ELF VAs and ends are exclusive. census.json retains the
dispatch blocks, operand bindings, FDE addresses, CIE bytes, range and CFI
programs, comparison masks, hashes, helper checks and differing offsets.

| Dispatch block | Call | Variant and tag | .text FDE | Extent | Raw equal | Equal outside relocations |
|---|---|---|---|---|---:|---:|
| 0x36b5b74 | 0x36b5bd9 | EvmRawTx, evmRawTx | 0xebf324 | 0x44b0c90..0x44b0e22 | 374/402 | 374/374 |
| 0x36b664b | 0x36b66b0 | Bole, borrowLend | 0xef6408 | 0x46d9270..0x46d95bf | 795/847 | 795/795 |

Both callers advance the payload pointer by eight and supply Action and type
with the listed literals. Writer byte +0x1b selects map (1) or array (0).
EvmRawTx uses 0x82 or 0x92. The map path stores data at 0x44b0d4b. Both
paths pass Unvalidated at 0x7db279 to 0x41a1c10 at 0x44b0d6f, the same
destination as the data field writer at 0x44f6e80 in owned-send.

Bole uses 0x84 or 0x94. At 0x46d9300 it takes the payload address +0x20
for the operation writer. The token qword comes from +0x18 at 0x46d93b2.
At 0x46d9418 the first word is compared with 0x8000000000000000. Equality
takes the absent amount path to 0x41997b0 at 0x46d9423. The other path
reads +8 and +16 and calls 0x41c6610 at 0x46d9481. The operation helper
indexes four signed table-relative displacements at 0x7bca28. Both linked
images select offsets 26, 215, 89 and 151 relative to the helper.

## Implementation and controls

The MIT driver from owned-gov instantiates the repository Action with
an owned Vec writer and struct maps. The owned-send build supplies its
private library copy including the inlined EvmBytes serializer. The
wrapper, Option representation and compiler partition are hypotheses.
Using 18 codegen units with ThinLTO and overflow checks reproduces both
arms in the same build. At 17 units Bole is 863 bytes. The earlier
15-unit library without the EvmBytes inlining change gives 387 bytes for
EvmRawTx. Neither alternative receives credit.

Two builds agree on the unlinked bodies and full comparison records.
The unlinked and linked bodies pass after excluding just the 20 recorded
four-byte PC32 and PLT32 operands with addend -4. The verifier flips each
of the other 1169 bytes separately and tests short extents. Each changed
displacement passes the masked comparison but fails destination equality.
No raw-identical arms, two relocation-qualified arms and zero unmatched
in the registered selection. The two arms and four matching helpers have
equal CIE and FDE programs excluding CIE distance and initial PC, no LSDA
and no observed vtable dispatch.

Four of six distinct direct helpers match independently outside their own
relocations. They are write_str (0x41c6610), reserve (0x43bd910),
BoleOperation (0x3d4ebc0) and serialize_none (0x41997b0). The last two
are outside this lane and checked only as call dependencies. No helper
is registered. Helper bodies are selected by the actual linked destination
and agreement with the saved object. No trimming or padding is used.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU nm 2.42, Cargo and rustc
1.95.0. From the repository root using fresh output paths, or reuse the
two previously verified owned-send builds. No target or probe is executed.

```sh
g=research/work-items/RE-005-i3912-owned-gov
s=research/work-items/RE-005-i3912-owned-send
p=research/work-items/RE-005-i3912-owned-raw-bole
for i in a b; do
    bash "$g/build.sh" work/gov9$i
    bash "$s/build.sh" work/send9$i work/gov9$i
    bash "$p/build.sh" work/more9$i work/send9$i work/gov9$i
done
python3 -B "$p/census.py" --builds work/more9a work/send9a work/more9b work/send9b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write with the two-build command to regenerate bodies.bin and
census.json. Registration uses `python3 -B "$p/register.py"` followed by
`make catalogue`. offline.log captures the build summaries and controls.
The intermediate rlib hashes differ between work paths.

## Gaps

The unsigned writer at 0x3d51450 is 901 bytes versus 926 compiled.
The newtype serializer at 0x41a1c10 has 457 bytes on both sides but
224 non-relocation differences. Node tests writer +0x1a before loading
the byte pointer and length. The candidate hoists both loads. The
respective LSDA addresses are recorded without an equivalence claim.
Transitive callees, final relocations, data placement, complete behavior
and the component denominator remain open. No gate change. Next test
whether separating the binary and human-readable EvmBytes paths keeps
the pointer and length loads inside their respective branches.
