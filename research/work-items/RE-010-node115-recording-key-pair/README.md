# RE-010 #3924 · Nested key routers at 0x4e0fd10 and 0x4e10080

Component action-dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 8bef929f32. Static analysis. Addresses are ELF virtual addresses.

## Evidence

Do the timed and recording MultiSig wrappers share a selector body?
The calls below are at +0x5cf in the 2281-byte FDEs starting at 0x551cb40
and 0x5536770. [census.json](census.json) retains their destinations,
the complete router bytes, helper hashes, relocation fields, table words
and routes. Slot 29 reaches 0x59d9bb0 in recording and 0x59d9cb0 in timed.
Slot 75 reaches 0x58c1ac0 and 0x58c1900 respectively. The recording
callees already have windows from 944bcad6bb and 79b1fa1e62.

## Implementation and comparison

[routers.py](routers.py) rebuilds the selector from src/action-dispatch
with the [central harness](../RE-010-node115-key-selector-body/verify.py)
and its memcpyopt-first pipeline. The central Rust section is 865 bytes.
Move the receiver to Nested, match on its boxed inner action, and
recurse on Nested for slot 52. This gives one 873-byte unplaced object
section that matches both copies outside their respective fields.

| Parent call | Complete .eh_frame extent | Table | Raw equal |
| --- | --- | --- | --- |
| 0x551d10f | 0x4e0fd10..0x4e10079 | 0x915b34 | 782/873 |
| 0x5536d3f | 0x4e10080..0x4e103e9 | 0x915ca4 | 781/873 |

The +5 load reads RSI +24 before the first dispatch. Slot 52 at +45
advances RSI by eight before repeating the load at +49. Each table's
92 signed words resolve to the same relative offsets as the corresponding
Rust object relocations. Each code section has one PC32 table field and
29 PLT32 calls with addend -4. The verifier walks every arm, checking
the method at each call against the arm classifications, the linked
destination against the per-copy address list, and each helper FDE.
Subaccount transfer, vault distribute and vault transfer share
0x532fb00. Opaque callees and their original types remain unproven.
The 873 single-byte mutations and 92 table-entry changes per copy all
break either byte equality, a checked binding or table agreement.

The denominator is two distinct FDEs, zero raw-identical,
two relocation-qualified and zero unmatched. Of 1746 bytes, 1563 agree raw
and all 1506 outside the 60 fields agree. The routers share one compiler
section in [bodies.bin](bodies.bin). No table bytes, central copies or
callees are counted. The standalone rustc flags and source hashes appear
in census.json. Each run requires two identical builds.

The selector symbol from the same ELF object owns the compiler frame.
Both node FDEs (0xf27368 and 0xf27490) refer to the 24-byte CIE
at 0xca6ed8. After resolving the CIE and function pointers, the CIE,
range and 280-byte tail including padding match in both copies.
Neither has a personality or LSDA. The comparator rejects a one-byte
shorter range and a bit flip at each CIE and tail position separately.
This comparison adds no text bytes.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33 and rustc 1.95.0 (59807616e).
From the repository root, only static comparisons run.

```sh
p=research/work-items/RE-010-node115-recording-key-pair
python3 -B "$p/census.py" --write
python3 -B "$p/census.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
python3 -B -m unittest tests.test_action_dispatch_key_selector_115
make verify catalogue-check
```

## Limits

The jump tables agree after resolving relative offsets. This does not
establish their final link placement. Opaque method signatures, state,
helper internals, vtables and whole-image placement remain open. No gate
change. Next compare group selection at 0x4d90ba0 and 0x4d90d40.
