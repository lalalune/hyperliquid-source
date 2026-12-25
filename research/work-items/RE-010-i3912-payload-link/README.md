# RE-010 #3912 · Linking the 92-way multisig payload method

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source checkout was `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The [previous Rust method](../RE-010-i3912-multisig-payload-match/README.md)
was compared at `b18227d9e3`. Its verifier used the observed arm addresses
and GOT slots for placement. This experiment checks whether the same
addresses follow from other evidence with the entire dispatcher withheld.

## Evidence

Change type is non-UI. [place.py](place.py) builds the MIT method twice
using the existing generator and synthetic exercise. Both directories give
the same relocatable object and 1,582 identical replies. [object.json](object.json)
retains every relevant ELF relocation, both unwind records and build hashes.
The original [unlinked bytes](../RE-010-i3912-multisig-payload-match/rebuilt.hex)
are checked against the complete STT_FUNC sections. The experiment reads the
captured ELF as data. Only the independent Rust probe runs.

| ELF virtual range | Complete bytes | Raw before placement | Equal outside object RELA | Equal after placement |
| --- | ---: | ---: | ---: | ---: |
| [0x36c3180..0x36c5348](dispatch.bin) | 8,648 | 8,561 | 8,560 / 8,560 | 8,648 |
| [0x79b120..0x79b290](table.bin) | 368 | Unlinked zero cells | All 92 cells are PC32 | 368 |

The dispatcher is one complete .text FDE and has one incoming relative
slot at 0x64e8120. The test fills its entire range with 00, then ff, before
deriving any destinations. Both runs produce identical [records](placement.json).
Addresses below use the ELF virtual address space.

1. For each of the 20 user checks, match the [fixed](../RE-010-i3912-payload-fixed-checks/README.md)
   and [owned](../RE-010-i3912-payload-owned-checks/README.md) Rust objects
   across *all* other FDEs of equal length. The inputs to matching are
   action index, source offset and digest, relocation offsets and kinds,
   and Rust symbol names. Neither earlier candidate addresses nor observed
   slot, callee or target bytes from those reports select a match.
2. Seven receivers have multiple matches outside their object relocations.
   Require the recover call to enter a 584-byte FDE whose call at +28
   reaches the corresponding multisig wrapper from the
   [paired layouts](../RE-005-node115-action-signing/verify.py).
   Its indirect call at +80 must reach 0x1536a90. The wrapper distinguishes
   UsdSend from Withdraw, CDeposit from CWithdraw and the three matching
   abstraction, staking and portfolio checks. Each surviving receiver has
   exactly one R_X86_64_RELATIVE slot. The 20 slots occupy
   [0x64e8e30, 0x64e8ed0). Their order differs from enum order.
3. Search for the 105-byte fallback outside its PLT32 field and verify that
   the destination matches the independent
   [agent object](../RE-010-node115-action-signer-entry/README.md).
   The unique pair is 0x3703e90 and 0x421bb70.
4. Compute local arm VAs from the rustc .rela.rodata.dispatch addends and
   the known function base. Scan every four-byte-aligned position in
   .rodata with space for a complete table. The first cell already gives
   one candidate. All 92 signed offsets (92 different local destinations)
   agree there. The table and placed dispatcher are diagnostic comparisons.
   Only the original unlinked Rust text with its 22 ELF relocations is
   proposed for the registry. The table contributes no data credit.
5. Compute S + A − P on the 20 GOTPCREL, one PLT32 and one PC32 fields
   of the Rust object. Each occupies four initially zero bytes, with
   addend −4. Compare the result without masks. Relocate the CIE pointer
   and initial PC in both Rust FDEs. Both CFI programs and the shared
   zR CIE agree byte for byte. Neither FDE has an LSDA.

The test redirects CWithdraw to CDeposit and vice versa. Every fixed byte
still matches, but the placed comparison rejects the swap. Additional
controls cover shifted and omitted fields, the wrong relocation kind,
an extra GOT alias, each of the 92 table cells and altered unwind data.

## Reproduce

Use Linux x86-64 rustc 1.95.0 with LLVM 22.1.2, edition 2021, opt-level 3,
overflow checks on, GNU ar and Python 3 with pyelftools for the rebuild.
From the checkout root, run the following commands. [offline.log](offline.log)
records the results. Archive-only replay uses the standard library.

```sh
p=research/work-items/RE-010-i3912-payload-link
python3 -B "$p/place.py" --rebuild
python3 -B "$p/place.py"
python3 -B -O -m unittest -v tests.test_action_wire_payload_link_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

The previous observations informed the Rust model and choice of anchors.
The held-out comparison tests the placement independently of the dispatcher
operands at replay time. The public route checks return synthetic replies
in the probe. The real receivers and recovery children are distinct
compilations. This gives no additional code credit for their bodies or
for the fallback, and establishes neither signature validity nor component
identity. A next question is whether one linked build also reproduces
the receiver cleanup paths and personality references.
