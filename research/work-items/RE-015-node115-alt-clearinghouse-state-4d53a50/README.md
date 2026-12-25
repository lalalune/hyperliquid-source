# RE-015: clearinghouse state of one user on one venue, second copy: 0x4d53a50

Node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; nothing is linked or run.

| Address | Bytes | Raw-equal | Fields | Result |
| --- | ---: | ---: | ---: | --- |
| 0x4d53a50 | 1,522 | 1,429 | 24 | equal outside the fields, with equal unwind program and exception table |

## Observations

- The body equals `0x2b91f90` outside its operands. RE-015-i3921-functions-r3b-115 matched that function and describes what it does.
  Its harness is built here without a change (`cases.json` names its manifest).
- Three operands lead elsewhere: the collector of the position rows (`0x5b87d90` for `0x2370ff0`), the tree walk that empties the cache
  (`0x51db960` for `0x24465c0`) and the drop of the cache (`0x4dfb650` for `0x2ca4280`). All others reach the same addresses.
- Direct calls: `0x5b35702`, `0x5b37892`, `0x5b39b12`, `0x5b3aa72`. The first two are in functions registered as recursive bridges of rayon.

## Unknowns

- `records.json` lists under `referents` how far each callee is shown. Those that are not equal bodies are stand-ins, bound by the place of the call.
- Names of types, fields and the function are descriptive. No component gate changes, no claim about a linked image.

## Replay

    HLM_TARGET=<scratch> python3 -B research/work-items/RE-015-node115-alt-clearinghouse-state-4d53a50/verify.py --rebuild --controls

`offline.log` is the output, from two builds in separate empty target directories.
