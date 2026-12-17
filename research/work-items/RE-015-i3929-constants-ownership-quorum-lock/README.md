# RE-015 #3929: AwsName to quorum-wrapper lock diagnostic gate

- Component: constants data consumed by the node-runtime quorum wrapper and its lock helper; no reassignment of function ownership.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base/reference: `1adeb7f9141e8f00ffc700769619bc631a1c700f`; independently authored static checker, no external source.
- Claim: observed caller/data edge, not a reconstruction or identity claim. No gate, registry, existing packet, or denominator changes. The existing constants denominator stays 47 first-party windows / 36,372 bytes.

## New result and overlap

The incoming-reference census listed `0x4fbd920` only as a STATIC_CONFIG consumer. The vault-summary cache-writers packet included it in a general lock-word census. Neither described this consumer or its callers. The gossip-tcp-greeting and gossip-reload-callers packets already reached wrapper `0x4fb98f0`, including its `ClientBlock::hash_quorum` label, but did not trace its configuration use. This packet joins those previously separate facts and resolves the exact name-dependent branch in the lock helper. It does not analyze the hash algorithm or cryptographic behavior.

The earlier candidate `0x5a6dd30` was rejected after finding that RE-017-node115-native-checkpoint-object-key already resolved its AwsName formatting edge. The seed catalogue reports no inferred address seeds. The chosen addresses instead come from the authenticated FDE index and the existing STATIC_CONFIG xref census. Searches of work-item READMEs for the chosen helper found no prior semantic packet; the two census records above were checked separately.

## Binary observations

All coordinates are original ELF VAs, not rebased analysis addresses. `observations.json` preserves file offsets, FDE/LSDA addresses, complete body hashes, selected original instruction bytes and disassembly. Both complete FDEs decode without gaps:

| Role | Half-open FDE range | Bytes |
| --- | --- | ---: |
| Labelled wrapper | `0x4fb98f0..0x4fba20d` | 2,333 |
| Lock helper / configuration consumer | `0x4fbd920..0x4fbde1f` | 1,279 |

1. RELATIVE slot `0x64e7348` resolves to wrapper `0x4fb98f0`. At `0x4fb9909`, the wrapper addresses the 24-byte `ClientBlock::hash_quorum` label at `0x919b54`. The untracked arm passes `rdi = [entry_rdi] + 0x10`, and `rsi = rsp + 0x150`, a record containing that label. Its call at `0x4fb99a9` reaches `0x4fbd920`. A second, tracked-arm call at `0x4fba100` reaches the same helper. A complete E8/E9 candidate search over `.text`, confirmed by decoding from the containing FDE start, finds exactly these two calls. No RELATIVE relocation takes the helper address. This is not an exclusion of arbitrary indirect calls or code outside FDEs.
2. At `0x4fbdce4..0x4fbdcf6`, the helper adds `[rsp+0x58]` to `xmm3`, compares the result with the binary64 value **3.0** at `0x459608`, and exits the configuration arm on `jbe`. Equality, lower values and unordered/NaN comparison bypass the arm. The preceding time and lock operations are context, not a complete timing model proven here.
3. At `0x4fbdcf8`, GOT `0x64e0918` resolves through RELATIVE relocation to the already attributed STATIC_CONFIG cell `0x64f06c0`; its initializer relocation resolves to `0x17785f0`. Guard `+0x50 == 0` leads directly to the byte load at `+0x48`. Otherwise the slow arm at `0x4fbdd4d` calls Once through slot `0x64df9f0 -> 0x5c87d50`, using the constants vtable `0x6411220` and Location `0x6411248`, then reloads the same byte at `0x4fbdd76`.
4. Both arms enforce tag `<= 32`, then test bit `tag` of `0x10078c000`. Reading the relocated descriptor entries in the already attributed AwsName table at `0x6410ce8` gives exactly:

| Tag | Binary table name |
| ---: | --- |
| 14 | HeavyTestnet |
| 15 | HeavyMainnet |
| 19 | SoloTestnet |
| 20 | SoloMainnet |
| 21 | LockerTestnet |
| 22 | LockerMainnet |
| 32 | SoloSandbox |

5. Only a selected tag reaches the second cell guard at `0x64f01d8`. A nonzero guard calls Once with cell `0x64f01c0`, vtable `0x63fe250`, and Location `0x63fe278`. Both outcomes return through `0x4fbdd2a`, which moves the previously computed `r13d` into `eax`. Thus the demonstrated configuration-dependent effect is forcing a second lazy cell, not selecting the quorum return value. The payload of that second initializer is not inferred here. Preservation across the Once calls assumes the standard x86-64 System V callee-saved-register ABI.

## Checks and controls

From repository root, with Python 3.12.3, Capstone 5.0.7 and pyelftools:

```sh
python3 -B research/work-items/RE-015-i3929-constants-ownership-quorum-lock/check.py
make -j2 doctor verify > work/worker45-doctor-verify.log 2>&1
make -j2 reproduce > work/worker45-reproduce.log 2>&1
```

`check.py --write` regenerates the compact observations; ordinary invocation requires exact agreement. The checker authenticates the complete input before parsing, then checks both FDE bounds, body hashes, selected instructions, resolved GOT references, name-table entries and the two caller sites. It runs 5,376 algebraic cases: all 256 byte values, seven floating-point boundaries (including both adjacent values around 3.0, infinities and NaN), and three second-cell states. These are logical consequences of the decoded branch conditions, not differential execution of the node or an independent behavior implementation.

Ten in-memory one-bit corruption controls bypass only the whole-file digest guard so that semantic checks are exercised: threshold, STATIC_CONFIG displacement, AwsName field offset, mask, upper tag bound, fast and slow branch destinations, caller displacement, second-cell address, and table-entry length. Every mutation is rejected. No corrupted artifact is written. Boundary tags 13/14/15/16, 18/19/22/23, 31/32/33 and invalid enum bytes 79..255 are included. Hardware bit-test wraparound cannot admit tag 78 because the explicit `<=32` guard precedes it.

## Verification and limitations

See `offline.log` for exact observed outcomes and synchronization limitations. All analysis is static. No captured binary, service, chain action or Rust probe was executed. No compiler byte comparison or whole-component identity is claimed; normalization masks: none. Existing constants data ownership is reused and its selected relocation/name bytes rechecked, not expanded into a new denominator.

The two FDE body hashes bind context that this packet does not interpret: lock tracking, TLS, time helpers, cleanup and exceptional paths. The direct-call census excludes register-indirect call provenance and FDE-less code. The original Rust type/CGU of the helper remains unestablished. Names come from binary descriptors; live configuration is unknown. In particular, a delayed call on any other name does not enter this second-cell force arm, but no claim is made about diagnostics elsewhere.

Next bounded question: identify the initializer behind `0x64f01c0` and its payload to determine the exact purpose of this slow-lock side effect, without assuming an alert is emitted merely because a lazy cell is forced.
