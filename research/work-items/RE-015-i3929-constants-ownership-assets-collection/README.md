# RE-015 #3929: STATIC_CONFIG edge into an assets collection producer

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: constants data consumed by a provisionally assets-attributed collection producer.
- Base: `700cb242251071ab2bf41a79a9d830717e1846d3`. Latest main inspected: `a3b36188d`, fetched successfully once; no merge/rebase or prior-packet changes.
- Claim: static caller/data and control-flow observations. No implementation or identity claim. Constants denominator remains 47 first-party windows / 36,372 bytes; no registry or gate changes.
- Authorship: new MIT checker and analysis, no copied inferred source.

## Question and overlap

Does the previously noted STATIC_CONFIG gate in `0x44789d0` select a collection result, and how does a caller reach it?

The previous quorum-lock packet's next question (initializer `0x1568de0`) was rejected as overlapping RE-005-node115-lu-lazylock-value and build-mode-arg-selection. The incoming-reference census lists this new consumer without semantics. RE-015-node115-par-filter-map-warning mentions `0x44789d0` as the other reader of a shared flag, explicitly “not examined further.” The assets mapped inventory brackets it as an uncompared assets residual; that allocation is not independent proof of its Rust type or crate. Latest-main README searches found no semantic packet for the selected body or caller. The seed catalogue has no inferred address seeds.

## Binary evidence

All addresses below are original ELF VAs, half-open ranges. `observations.json` records selected original instruction bytes, resolved references, file offsets, whole-FDE hashes and FDE/LSDA addresses. Both FDEs decode completely:

| Role | FDE range | Bytes |
| --- | --- | ---: |
| Caller | `0x4472ba0..0x4472e96` | 758 |
| Collection-producing consumer | `0x44789d0..0x447946b` | 2,715 |

1. The complete .text E8/E9 candidate scan finds no direct calls/jumps to the consumer. The only RELATIVE relocation taking its address is `0x64eaab0 -> 0x44789d0`. Scanning all four-byte displacement positions for this GOT slot, then validating RIP operands by decoding from the containing FDE start, finds one call: `0x4472bc2` in the caller above. This excludes neither register-indirect calls nor FDE-less code.
2. The caller saves entry RDI in R15, passes it as RSI, and passes its own `rsp+8` as RDI. The consumer saves RSI in R14 and RDI as the output pointer. The caller reads the resulting first word immediately at `0x4472bc8`. This establishes the input-object/output-buffer ABI edge without assigning a Rust collection type.
3. After an initial helper call, `[input+0x140] == 0` branches to `0x4478aee`, outside this gate. Nonzero enters the configuration arm. At `0x4478a23`, GOT `0x64e0918` resolves to STATIC_CONFIG `0x64f06c0`, whose initializer relocation is `0x17785f0`. The consumer tests state dword `+0x50`, forcing Once if nonzero, and reads the name byte `+0x48`. The slow path uses vtable `0x6411220`, Location `0x6411248`, force flag 1 and slot `0x64df9f0 -> 0x5c87d50`, then rejoins the same byte load.
4. First read: unsigned `(name - 19) < 8`, or name 10 or 32, goes directly to `0x4478a45`. Otherwise the code checks the Once state again and reloads the byte. Second read: values at most 31 with bit set in `0x8000c000` (14, 15, 31) also join directly. Every other value loads the .bss byte `0x64ffe80` at `0x4479319` and unconditionally jumps to the same join.
5. The loaded EAX value is dead: there is no read of it or inherited flags before RAX is overwritten by the LEA at `0x4478a6a`. The join loads the input's 16 bytes at `+0x68`, initializes a three-word temporary to `[0,8,0]`, and passes the temporary and a record containing those input bytes to helper `0x3d9c150`. All normal gate exits reach that same block. Thus the observed name-dependent effects here are Once forcing and an optional discarded byte load; they do not select a different collection-building branch. This does not erase initializer, panic, or concurrency effects.

The independently read AwsName descriptors identify the first bypass set as Ea2, SoloTestnet, SoloMainnet, LockerTestnet, LockerMainnet, RpcTestnet, RpcSandbox, RpcMainnet, RpcMainnet2, SoloSandbox; the second as HeavyTestnet, HeavyMainnet, WebSandbox. The checker permits different byte values on the two reads instead of assuming stability.

## Reproduce and controls

From repository root on the authorized Linux checkout:

```sh
make -j2 doctor verify > work/worker45/doctor-verify.log 2>&1
make -j2 reproduce > work/worker45/reproduce.log 2>&1
python3 -B research/work-items/RE-015-i3929-constants-ownership-assets-collection/check.py
(cd research/work-items/RE-015-i3929-constants-ownership-assets-collection && sha256sum -c MANIFEST.sha256)
git diff --check
```

Python 3.12.3, Capstone 5.0.7, numpy 2.3.5, pyelftools; analysis options x86-64 detail mode, no normalization. `check.py --write` regenerates observations. Ordinary invocation authenticates the full ELF digest and requires exact observation equality. Full FDE hashes bind context, not semantic understanding of every instruction.

Checks include exact branch/operand/call expectations, relocation targets, complete FDE decoding, an instruction-register liveness check, the caller census and 65,536 first/second-name combinations (all byte boundaries and invalid names included). These algebraic cases validate consequences of the asserted machine predicates, not execution of the target. Twelve in-memory corruptions bypass only the initial digest check and are rejected by semantic checks: caller/config slots, input branch, range, two special names, bit bound/mask, flag address, join, slow rejoin and collection call. No mutated ELF is written.

## Results and remaining gaps

See `offline.log`. Doctor/verify, reproduce, focused checker and manifest checks passed. The controller initially could not create a heredoc temporary file (no space left); passing the command as a quoted argument to the same supplied helper allowed remote work to continue. An initial scratch filename shadowed Python inspect; it was renamed. The first liveness assertion incorrectly prohibited reads after RAX had been overwritten; the final checker tracks the overwrite explicitly. No verification failure was bypassed.

No Rust implementation or compiler-byte comparison is supplied; masks: none. Whole-component, helper, unwind-behavior and full-ELF equivalence remain unmeasured. The consumer's collection type, the meaning of input +0x140, helper `0x3d9c150`, and writers/meaning of the flag remain unknown. Assets ownership remains the existing catalogue inference. System V callee-saved-register behavior is assumed for Once/helper calls. No captured execution, networking beyond the authorized fetch, or external side effects occurred.

Next bounded question: resolve `0x3d9c150` and its input record to identify the collection-building operation independently of the name gate.
