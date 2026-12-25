# RE-006 · #3915 · HIP-3 order admission at 0x5aed4a0

Can the two call operands in this orderbook window be predicted from Rust code and the ELF link tables without reading either operand?

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `c6a201f3d929ab621c6d81e0a853e1f9382fce58`. Shared checkout at replay `95f2a97a7eb4d7f7f2ed0d966e6ad16a3bcc0d88`. The two relevant registry rows are identical at both revisions. New work is MIT.

**Partial result.** Both four-byte displacements are predicted exactly. The single 554-byte window gains six equal bytes, from 546 to 552. Two non-relocation bytes still differ. One unmatched window, zero raw-equal or normalized-only windows. No registration, denominator or gate change.

## Reproduce

From the repository root on Linux x86-64 with local rustc 1.95.0 (LLVM 22.1.2), Python 3.14.10 and Capstone 5.0.7, run

```sh
p=research/work-items/RE-006-node115-i3915-pair-a
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier builds twice in sequence with `rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes` and distinct output files in ignored `work/i3915-pair-a/`. Both objects must be identical. This std-only object probe needs no Cargo dependencies, lockfile or executable linker. Default replay compares the entire regenerated JSON. The original capture used the same command with `--write`. All analysis is offline and static.

## Evidence

Change types: non-ui

Test results: [validation.log](validation.log) records the two builds, complete replay, controls, tool versions, input and output hashes. Repository-wide checks are assigned to the coordinator.

Proof of change: [records.json](records.json) includes original, unlinked and placed code, exact differences, ELF records, FDEs, decoded calls and boundary comparisons. All coordinates are ELF virtual addresses with exclusive ends unless marked file offsets. The [earlier probe](../RE-007-node115-hip3-order-check/) decoded both operands from the caller. This packet independently computes their values. The names and expected edges were already known.

Runtime logs: [offline validation](validation.log) covers this packet only. No captured binary was executed.

The actual FDE at `0xfcc0a4` covers `0x5aed4a0..0x5aed6ca`. Both caller bodies decode to 139 instructions with local branch targets on instruction boundaries. Three selected direct xrefs at `0x517bb28`, `0x57cb0ea` and `0x5a21fbe` reach this start and immediately test a word against `0x1a2`. Each enclosing FDE was decoded from its start. No exhaustive caller census is claimed.

## Implementation and comparison

[admission.rs](admission.rs) adapts the MIT RE-007 layout probe, reduces the error enum and replaces the risk stub with an unresolved Rust symbol. The symbol body exactly reproduces the registered unlinked candidate. [verify.py](verify.py) reuses the earlier ELF and object readers and checks actual FDE records and CIE encodings. It resolves the two rustc GOTPCREL records before comparing the caller, using `slot + addend - (start + offset)` with addend −4. No caller bytes are masked.

| Rust symbol | Field offset | Independent lookup | Predicted bytes |
|---|---|---|---|
| check_cross | 252 | Unique GOT RELATIVE addend for the matched Rust function, slot 0x64e5a90 | f0 84 9f 00 |
| memcmp | 318 | Unique GOT GLOB_DAT for dynamic symbol memcmp, slot 0x64dfb50 | 6e 25 9f 00 |

The first 69 bytes of the [risk Rust comparison](../RE-007-node115-position-queries/) occur once in the whole target .text. Its complete FDE is `0x4488820..0x44889e4`. The verifier rechecks all 404 bytes outside its 12 recorded four-byte relocation fields against the retained compiler body. It obtains the slot from .rela.dyn without using the risk packet's caller or linked operand lists. This is independent of the caller displacements, conditional on the source attribution and the node's own link layout.

At `0x5aed59a` the caller calls through the first slot after copying 20 user bytes to the stack. The second slot is loaded into R13 at `0x5aed5db` and called at `0x5aed621` with EDX = 20. The names of fields, the by-value Rust signature and the business meaning of tags remain inferences. The callee's Rust probe accepts a reference. Pointer passing at this edge does not establish ownership.

## Results and limitations

At `0x5aed676` the target compares R12 with 9,999 and jumps above. Rust compares with 10,000 and jumps above or equal. Both unsigned predicates first branch at 10,000 for the full u64 domain and have the same destination. Offsets 473 and 477 remain unequal. Replacing either byte alone moves the threshold to 9,999 or 10,001. Each +8 slot shift introduces an additional mismatch. Flipping bit zero at every position individually rejects 554/554 against the exact residual triples.

This resolves the two operand placements only. Rust source experiments with alternate comparisons and cold paths did not close the branch difference. The transitive risk relocations, runtime memcmp implementation, full data and ABI, behavior and whole ELF remain open. Next, test whether separate compilation of the asset conversion with its caller's dex-index calculation preserves the node's branch ordering and predicate together.
