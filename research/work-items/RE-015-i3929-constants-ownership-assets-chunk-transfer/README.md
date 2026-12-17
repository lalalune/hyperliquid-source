# RE-015 #3929: STATIC_CONFIG assets arm to chunk ownership transfer

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: constants consumer edge into the provisionally assets-attributed collection producer; no ownership reassignment.
- Source/base: `26d0c24ce9c3a109b2138e7a50e1d12c6cacbcee`. Initial main inspected: `42a0081a4`; final fetch/check recorded in `offline.log`.
- Claim: static data dependency and layout observations. Independent MIT analysis/checker; no inferred source copied, no Rust implementation or compiled comparison claimed.
- Existing constants denominator is preserved: 47 first-party windows / 36,372 bytes. No gates, registries, earlier packets or source changed.

## Question and overlap

The prior `RE-015-i3929-constants-ownership-assets-collection` packet ended at unknown helper `0x3d9c150`. What does that helper do with the input record supplied after the STATIC_CONFIG name gate, and where does its output go?

Latest-main searches across work-item READMEs and records found no semantic treatment of `0x3d9c150` or its producer `0x3ebda40`. Whole-tree searches found only residual/caller ledgers: the residual ledger provisionally labels the appender `dependency:rust-alloc`, while the sysroot verdict records `fp`. Neither label establishes source ownership; this packet does not choose between them. The seed catalogue has no inferred address seeds. Existing name-gate proof is retained, not counted again.

## Observations

Coordinates are original ELF virtual addresses; all ranges are half-open. `observations.json` records file offsets, actual FDE/LSDA addresses, complete body digests, selected instruction bytes and every direct branch edge in the appender. Each listed body decodes completely; a digest binds uninterpreted context without implying semantic coverage.

| Role | FDE range | Bytes |
| --- | --- | ---: |
| STATIC_CONFIG consumer | `0x44789d0..0x447946b` | 2,715 |
| Chunk-to-output appender | `0x3d9c150..0x3d9c4ae` | 862 |
| Split/chunk producer | `0x3ebda40..0x3ebdd0a` | 714 |
| Capacity-growth helper | `0x43bd910..0x43bd99e` | 142 |

1. The consumer's GOT operand at `0x4478a23` resolves via `0x64e0918` to STATIC_CONFIG `0x64f06c0`, initializer `0x17785f0`; the guard and name reads remain `+0x50` and `+0x48`. After the gate, `0x4478a45..0x4478a7e` copies the input object's two words at `+0x68/+0x70` into a three-word input record; the third word is a stack-byte address. RDI points to a separate `[0,8,0]` output header and RSI points to that input record. The direct call reaches the appender.
2. The appender preserves the output pointer and forwards the input pair as producer R9/RSI, with the second word also passed on the stack. The producer halves RSI and uses `0x98 * half` to advance R9 at `0x3ebdb59..0x3ebdb60`, while subtracting the same half from the remaining count. Thus these words act as base/count for **152-byte input elements** on the split path. The third input word is forwarded by address; its type and callback use are unresolved.
3. Producer `0x3ebdc09/0x3ebdc0d` links chunks with next at `+0x18` and previous at `+0x20`. It returns a three-word linked-chain descriptor. The appender traverses next pointers, bounded by the descriptor count and a null check, accumulating each node's `+0x10` length. Carry at `0x3d9c222/0x3d9c226` takes a failure-call/UD2 path rather than silently wrapping the total.
4. The destination header is capacity/pointer/length at offsets `0/8/16`, supported jointly by its initialization, capacity-minus-length comparisons, pointer arithmetic, length stores, and growth-helper updates. Before transfer the helper compares the summed length with free capacity and calls `0x43bd910` with alignment 8 and element size 48 if needed. The same check exists per chunk. Equality does not grow. The growth helper checks `length + additional` carry, chooses the larger of twice capacity and required capacity, applies the size-dependent minimum (4 for size 48), calls `0x43bd550`, then updates pointer/capacity. Allocator success/failure internals remain outside this proof.
5. Each chunk has three payload-header words at `+0/+8/+16`; the next node's back-link is cleared when detached. The current node is passed to the release slot with size **40**. For an ordinary payload, destination offset is `(length*2+length)<<4`, copy count is `(chunk_length<<4)*3`, and the call at `0x3d9c33a` resolves to dynamic symbol **memcpy** through a `R_X86_64_GLOB_DAT` relocation. The destination length is then increased by chunk length. If the payload capacity is nonzero, its allocation is passed to the release slot with size `capacity*48`. Zero-length chunks skip memcpy. These observations establish contiguous transfer of **48-byte output records**, preserving their opaque bytes and nested pointers.
6. Negating a chunk's first word and branching on signed overflow at `0x3d9c2d5/0x3d9c2d8` singles out exactly `0x8000000000000000`. That path skips transfer and cleans up the remaining chain. Cleanup walks 48-byte records, reading nested capacity at record `+0x18` and pointer at `+0x20`, and passes `capacity*72` to the release slot. Then it releases the outer allocation and 40-byte node. This supports an ownership-bearing nested allocation, but does not establish the Rust enum variant or nested type. Normal transfer does not run this nested-record cleanup on moved records.
7. The consumer reads back all three output words at `0x4478a83..0x4478a92` and forwards the header to `0x3cc5ab0` at `0x4478aa4`. The previously unknown helper is therefore an intermediate collection appender, not the final interpretation of the collection. The subsequent helper remains unresolved here.

## Replay and controls

From repository root, no network and no captured execution:

```sh
python3 -B research/work-items/RE-015-i3929-constants-ownership-assets-chunk-transfer/replay.py
(cd research/work-items/RE-015-i3929-constants-ownership-assets-chunk-transfer && sha256sum -c MANIFEST.sha256)
```

Ordinary replay writes no files. Python 3.12.3, Capstone 5.0.7 x86-64 detail mode, pyelftools and the repository FDE parser are used. No disassembly normalization or masks. `--record` is an explicit authoring-only mode that writes the observation snapshot. Input identity is authenticated before parsing; replay checks all four FDEs, 125 reviewed instruction operands, 29 direct appender CFG edges and the memcpy relocation. This is focused static analysis, not exhaustive whole-node xref enumeration.

Fifteen in-memory one-bit corruptions independently exercise semantic assertions after bypassing only the initial digest guard: config slot, input field, appender/producer calls, chunk length and overflow branch, node size, sentinel branch, output stride, memcpy slot, reserve stride, nested stride, input stride, back-link offset and growth-overflow branch. No mutated ELF is saved. Sixty-eight algebraic boundary cases cover zero, exact spare capacity, one past capacity, signed sentinel neighbors, carry and large stride values. These check consequences of the reviewed instruction formulas, not differential target behavior or arbitrary malformed-memory execution. Structural assumptions are valid producer-created chains and capacity >= length.

## Verification and remaining gaps

`make doctor verify` and `make -j2 reproduce` passed, with verbose logs under ignored `work/`. Focused replay and manifest results are retained in `offline.log`. Full suite/catalogue are coordinator-owned. No builds were required. All commands ran through the supplied controller in the authorized remote checkout.

This closes the concrete data edge from the existing constant-gated assets arm through a 152-byte input split, linked chunks, and 48-byte contiguous output to the next consumer. It does **not** identify original Rust types, resolve producer leaf `0x3914880`, scheduler/join `0x3b91b00`, allocator `0x43bd550`, release helper internals, or following consumer `0x3cc5ab0`. The release slot's purpose is inferred from size/pointer usage and cleanup patterns, not independently reconstructed. Cleanup calls `0x3d88140` and `0x45922d0`, LSDA behavior and exception propagation remain unimplemented. The exact sentinel meaning, concurrency behavior, initialization side effects, full helper closure, compiled bytes and whole-ELF identity remain open. No acceptance-gate change requested.

Next bounded question: resolve leaf `0x3914880` to determine how a 152-byte input element produces an ownership-bearing 48-byte output record, or resolve the downstream `0x3cc5ab0` collection interpretation.
