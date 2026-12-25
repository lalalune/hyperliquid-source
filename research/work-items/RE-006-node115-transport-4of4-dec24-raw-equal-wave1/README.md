# RE-006 #3911 · Blind relocation placement of 21 transport windows

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered or changed and no gate changes.

## Question

The registry holds these windows as compiled bodies whose relocation fields are masked in the comparison. Can the
fields be filled in without reading them in #115, so that the whole body equals the node?

## Result

21 windows, 3136 bytes: every byte equals #115 ([records.json](records.json), [placed.bin](placed.bin)). None of them is
raw-equal in the registry at fd0f068803.

| Harness | Sources | Windows |
| --- | --- | --- |
| `ip-config-reader` | RE-012-node115-ip-config-reader | `0x15041b0 0x1504280 0x26a4020 0x26a40c0 0x26a4140 0x422eac0 0x422ecc0 0x4773910 0x47739c0 0x4773b10 0x50dd470 0x50dd570` |
| `ip-semaphore` | RE-012-node115-ip-semaphore-constructor | `0x16e5e20 0x16eee50 0x24a9a20 0x2503400 0x5a35410` |
| `async-greeting` | RE-012-node115-async-greeting, eight units | `0x26a8c60 0x57d7770` |
| `evm-decode` | RE-012-node115-transport-evm-decode | `0x26ae7c0` |
| `a-frame-send` | RE-012-i3911-a-frame-send | `0x2cede00` |

The packet sources are compiled unchanged. The Cargo roots in [harness/](harness/) replace registry packages by the
copies in this repository, and declare jemalloc without building it.

## Method

[placer.py](placer.py) works on a copy of the node in which all bytes of the 21 windows are `0xCC`. A field gets its
value from what the compiled symbol is:

| Rule | Fields | Basis |
| --- | ---: | --- |
| `content` | 97 | the only address in #115 with the code or data of the symbol, its dynamic symbol, or a registered jemalloc entry point |
| `witness` | 3 | the address that another compiled function gives for the symbol, read in the one #115 function that has its code |
| `near` | 41 | several equal copies, direct call: the copy nearest to the window |
| `near-ref` | 16 | several equal copies, other fields: the copy whose nearest reference from outside the windows is nearest |

## Limits

- `near` and `near-ref` are heuristics: each codegen unit keeps its own copy of such code, near its users. In a wider
  trial over the open transport and storage windows `near` was right for 196 of 224 fields and `near-ref` for 150 of
  199. These 21 windows were kept because they came out equal; windows where a rule failed are not listed as results.
  The final comparison, not the rule, shows that the choice is right. Only `0x26ae7c0` and `0x2cede00` (479 bytes) use
  no near rule.
- Which compiled function belongs to a window follows from the code outside the fields. Where that leaves several, the
  window table in [verify.py](verify.py) names the codegen unit, or the literal: the closures for `read: ` and
  `read_to_string: ` have the same code. These choices are inputs taken from #115, so for `0x422ecc0 0x4773b10 0x26a40c0
  0x50dd470 0x26a4140` the field at 0x34 is not evidence of its own.
- The bodies are ready to replace the masked ones in the registry. That edit is left to the owners of those shards.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave1
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # five harnesses twice, about a minute
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave1_115.py
