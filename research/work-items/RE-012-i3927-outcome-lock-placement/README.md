# RE-012 #3927 outcome metadata cache lock placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on main `a8acb0a9348`. No captured executable ran.

## Attribution and bounds

The two calls at 0x2aedbf1 and 0x2cb91db both pass
`info_handler_outcome_meta_cache` from different addresses. RDI points to
rsp+0x3e0 and rsp+0x730 respectively, RSI takes RAX, RDX holds the name
and ECX holds 31. Both calls enter the complete FDE
[0x25034f0, 0x2503a33). Its only panic Location, referenced twice, is
the alloc B-tree map at line 306 column 46. That left it in the open
set of the function inventory. The caller arguments and comparison to
the same [profiled lock generic](../RE-012-i3927-node-runtime-dec24-wave19/)
as the other eight constructors support provisional node-runtime ownership.

## Result

[Compiler output](compiler.json) retains the full Rust symbol, body, ELF
relocations and unwind fields. The [original probe](../RE-012-i3927-compiled-25034f0-115/)
still yields 1,380 bytes at default settings. Scan limits 7, 8 and 9 yield
one identical candidate. At 8, all 1,231 bytes outside the 29 four-byte
fields agree. The range, CFA program, CIE, personality, LSDA and type
references agree under the repository unwind comparison. This includes the
[conditional owner release](../RE-012-i3927-115-25034f0/) on cleanup.

[Placement](verify.py) uses the sibling at 0x2504af0 for 28 operands.
It checks relocation kind, symbol after removing hash suffixes and
ordinal labels, and each resolved destination. A bijection on the full
names guards repeated calls. The memcpy import remains a GLOB_DAT slot.
The one substitution at +0x511 uses the previously observed Arc slow
path via slot 0x64e5f88. The verifier resolves the RELATIVE addend and
places the separate [RE-007 probe](../RE-007-node115-container-drops/)
at 0x2ee4040 with its own saved resolution table. All 473 helper bytes
agree. They receive no new credit. A separate ThinLTO experiment retaining
the constructor probe's foundation objects emitted a 487-byte helper
instead. [Helper log](helper.log) records that limitation.

[Placed bytes](placed.bin) come from the object and signed S + A − P
writes only. The [comparison](records.json) matches 1,347 of 1,347 bytes
without masking. These bindings use observed node addresses. Original
compiler flags, exact shared payload, observer implementations, joint
linking and component identity remain open. No acceptance gate changes.

## Replay

From the repository root with rustc 1.95.0, Python, pyelftools and Capstone

```sh
p=research/work-items/RE-012-i3927-outcome-lock-placement
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_outcome_lock_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes the three negative size controls,
1,231 changed fixed bytes and the redirected release slot. The focused
tests also change an addend, symbol, type, position, object bytes, LSDA
and loader binding. Use `--write` to regenerate the object and placement
files from scratch.
