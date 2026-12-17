# RE-011: which uncompared node 115 functions belong to evm

- Component: `evm`, issue 3918.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for extents and anchors, inference for owners. No gate or window changes.

## Question

128 uncompared functions were allocated to evm because they lie next to an evm function. Which are evm code, and
which evm functions did that list miss? The identity gate needs the answer for `total_function_windows`.

## Result

[verdicts.tsv](verdicts.tsv) lists 264 uncompared functions: the 128 leads, the core functions and CoreWriter
decoders named in the issue, and every function found by the census below.

| Owner | Claim | Functions | Bytes |
| --- | --- | ---: | ---: |
| evm | intrinsic | 159 | 540,616 |
| evm | inferred | 33 | 50,949 |
| dependency | intrinsic | 8 | 9,479 |
| dependency | inferred | 13 | 27,563 |
| other component | intrinsic | 21 | 31,720 |
| other component | inferred | 6 | 8,884 |
| open | | 24 | 29,165 |

- With the 276 registered first-party evm windows (472,208 bytes), evm has at least 468 functions.
  `total_function_windows` stays null: 24 functions are open, and a function without an anchor is not found.
- The largest part is decoders. The node has a first-party wire form for blocks and transactions
  (`SealedBlockWire`, `TxEip7702Wire` and eight more), each with up to eight reader functions.
- Adjacency is a poor guide here: `Trigger`, `PerpDex`, `UniqueKeyState`, `PerpMeta` and staking-link functions
  were on the evm list.

## How a verdict is supported

[audit.py](audit.py) reads the ELF, disassembles every function and checks each anchor in the table:

| Anchor | Meaning |
| --- | --- |
| `ty:` | the function uses a string record with exactly this text |
| `str:` | the function points at text starting with this; the used length is not checked |
| `loc:` | the function uses a panic Location in this source file |
| `slot:`, `got:` | this data slot holds the function; `got:slot@user` also names a function that reads the slot |
| `caller:`, `sole:` | a direct caller; `sole` means the only one, with no pointer to the function in data |
| `callee:`, `gotcallee:` | a function it calls directly, or whose GOT slot it reads |

*Intrinsic* means the function itself names an evm type, field, source file or table slot. *Inferred* means the owner
follows from callers or callees only. Names in the notes are descriptions, not recovered symbols.

The census lists every function that names one of 23 evm types or a file in `l1/src/evm/`. All 158 are in the table or
already registered.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-evm-function-ownership/audit.py --registry
python3 -m unittest tests.test_evm_function_ownership_115
```

Needs Capstone 5. Output is in [offline.log](offline.log). Controls: a dropped row is reported by the census, and a
wrong type, a wrong table slot, a short extent, a wrong status and a shared callee are rejected.

## Limits

- A type name shows what a decoder builds, not which crate it was compiled in.
- Serializers carry field names only. Those rows rest on field text such as `read_precompile_calls`.
- The `--registry` lines change as windows land. The anchors do not.

## Next

Place the 24 open functions, starting with `0x547e630` (5,034 bytes) and `0x22def80` (5,261 bytes).
