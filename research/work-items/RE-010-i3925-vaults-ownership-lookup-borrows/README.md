# RE-010 #3925: creation lookup descriptors are borrowed, not result buffers

- Component: vaults; creation-path memory ownership. New checker/docs: MIT.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `8f5a27498649834e20595395653e50b94b9c26bd`; current-main
  overlap check and exact verification results are in `validation.log`.
- Claim: observed complete-FDE memory effects; conditional inference of caller
  frame noninterference on paths that do not enter an external call.
- Included: `0x4eff000..0x4eff13c` and six direct creation callsites.
  Excluded: external boundary bodies, caller insertion, exceptions and dispatch.

## Resolved question and overlap

The [creation ledger packet](../RE-010-node115-vault-create-ledger-event/README.md)
leaves below-creator addresses passed to lookup helpers as possible overwrite
channels. The prior ownership packets close the constructor result and hash
helper channels. This packet closes the **call-free lookup channel** in both
inner creation bodies: RDX supplies a borrowed descriptor, not an output object.
No descriptor, its key, its rows, or any other caller memory is explicitly
written by this lookup. Only three register saves write the callee's own stack.

The existing [raw-groups comparison](../RE-002-node115-indexmap-raw-groups-link/README.md)
already compares the generic lookup against Rust. That identity/comparison is
not claimed again. The new result is its memory-effect boundary and the six
creation-specific borrow sites, checked directly against #115. Existing
order-value/fee packets use the same helper; they do not discharge these
creation frame escapes. Catalogue scope and the empty #115 seed record were
consulted, not interpreted as function boundaries. No inventory/literal inputs
changed or were reinterpreted; `make reproduce` is not applicable.

## Binary evidence

All addresses are linked ELF VAs. The actual `.eh_frame` FDE is 316 bytes,
fully decoded into 78 instructions, including unreachable NOP padding.
`observations.json` retains body and parser hashes, original instruction bytes
for ABI/return witnesses, all branch edges, external call relocations and caller
setups. No target execution or whole-function dump is used.

The input descriptor is read at `0x4eff024..0x4eff02f`:

| Relative field | Observation |
|---|---|
| RDX + 0 | eight-byte key pointer loaded into R9 |
| RDX + 8 | eight-byte row pointer loaded into RDX |
| RDX + 16 | eight-byte row count loaded into RAX |

The table argument supplies control pointer `[RDI]` and mask `[RDI+8]`.
The candidate index is checked against the count at `0x4eff07b`; equality and
larger indices enter the external boundary at `0x4eff129`. Candidate rows use
stride 96 (`lea index*3; shl 5`). The key comparison reads 16 bytes at key +0
and four at +16; the row key lies at row +72 and +88. These are observed input
roles, not recovered application type names or a validation of arbitrary maps.

At `0x4eff0fc..0x4eff111`, the return is zero when the low 16 candidate-mask
bits are zero, otherwise control-pointer minus eight times the bucket index.
It is a bucket handle, not a newly written descriptor or direct row pointer.
No claim about insertion after the caller consumes this handle is made.

| Caller FDE | RDX setup → call | Borrowed descriptor at caller RSP |
|---|---|---|
| `0x559ac10..0x559c260` | `0x559b835 → 0x559b843` | `[0x240,0x258)` |
| same | `0x559bc66 → 0x559bc74` | `[0x100,0x118)` |
| same | `0x559bd9c → 0x559bdaa` | `[0x100,0x118)` |
| `0x559e900..0x559ff73` | `0x559f525 → 0x559f533` | `[0x268,0x280)` |
| same | `0x559f977 → 0x559f985` | `[0x1d0,0x1e8)` |
| same | `0x559faae → 0x559fabc` | `[0x1d0,0x1e8)` |

Complete caller FDE decoding establishes exactly these direct calls to this
helper, not a whole-binary reference census. The two instructions between each
RDX setup and call set RDI to R14 and RSI to the hash; neither changes RDX.
Thus all six descriptor pointers are input borrows. Four are below the retained
creator `[rsp+0x210,rsp+0x224)` and two above it. None is a write channel on a
call-free lookup return, regardless of descriptor/key aliasing above caller RSP.
Creator field meaning itself remains the predecessor packet's inference.

## Proof boundary and replay

```sh
python3 -B research/work-items/RE-010-i3925-vaults-ownership-lookup-borrows/replay.py
(cd research/work-items/RE-010-i3925-vaults-ownership-lookup-borrows && sha256sum -c MANIFEST.sha256)
```

No-argument replay from repository root is deterministic, offline and does not
modify tracked files. Python 3.12.3, Capstone 5.0.7 and the repository ELF/FDE
parsers were used. `--record` is an explicit author-only observation refresh.
The checker authenticates the ELF and checks all 316 bytes decode. It rejects
unknown instruction semantics and explicit memory destinations, independently
supplementing Capstone's memory-write flags. Its finite CFG traversal explores
both conditional successors, tracks saved-register stacks at joins and verifies
the matching reverse pops and balanced sole return. Maximum private stack use
is 24 bytes; these stores and the caller's return address lie below caller RSP.

**Four external calls are proof cut points**, not silently assumed harmless:
`0x4eff0f6`, `0x4eff119`, `0x4eff136` use RELATIVE slot `0x64df520 → 0x1681da0`;
`0x4eff129` uses `0x64df620 → 0x1680cbf`. Their overflow/bounds positions suggest
failure paths. Their nonreturning behavior and transitive effects are not proven
here. The theorem is explicitly for entry-to-return paths encountering none of
these calls. No path through them is credited as read-only, even if it returns.

The original image is the positive control. Nineteen independent in-memory
corruptions reject scalar and SIMD writes, an implicit string store, mismatched
stack restoration, descriptor/key field boundary overlaps and overruns, row
stride, candidate equality boundary, return-mask width, a jump into an
instruction, an external call slot, and each of the six caller setups. These
check semantic witnesses without using the full-image hash as the rejection.
No artifact bytes are modified on disk. This is a static proof, not behavioral
execution across key/map fixtures or a newly compiled Rust implementation.

## Results and remaining gaps

`offline.log` records focused replay; `validation.log` records repository checks
and the final main overlap inspection. Full suite/catalogue remain coordinator
owned. No normalization masks, matched-byte credit or gate change is requested.

Assumptions: normal x86-64 SysV call/stack behavior, mapped valid inputs and
stack, and no asynchronous writes. The lookup may loop or fault on malformed
inputs; termination, memory-read safety and unwinding are not established.
External failure paths, map mutation after a hit/miss, the direct arm's
`0x2a8a8e0` path and other creation helper effects remain open. Full authorization
and whole-node identity remain unresolved. Next bounded question: prove the
insertion helper `0x582c250`'s effects on the owned entry descriptor versus the
retained creator, including its growth/copy dependencies.
