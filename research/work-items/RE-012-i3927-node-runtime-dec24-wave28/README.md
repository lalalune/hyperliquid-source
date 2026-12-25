# RE-012 #3927, dec24 wave 28: highest end height over replica_cmds (1 FDE, 882 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x595b1a0` (node-runtime, 882 bytes) equals one compiled function outside the relocation fields, over its
  complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

This closes the function that wave 22 (`RE-012-i3927-node-runtime-dec24-wave22`) left at 866 bytes. The harness is the
one of that packet with another body for this function.

## Observed

- The function lists the directories below `{root}/data/replica_cmds`, takes the five last, newest first, and collects
  one result for each. The collecting call is `0x5accff0`.
- It returns the highest value of the successful results. If there is none, the error is
  `no end heights found {results:?}`. A failed listing is returned as it is.
- The path string is freed last. There are two copies of that code up to the test of the capacity: one after a failed
  listing, one at the end.

## Method

The two copies are what wave 22 missed. They appear if the path is moved into an explicit `drop` after the result list
is gone. Size and equal instructions of 212:

| Form | Size | Equal |
| --- | ---: | ---: |
| path dropped at the end of its scope (wave 22) | 866 | 193 |
| the listing error path drops the path by hand | 882 | 198 |
| whole body as one chained expression | 882 | 161 |
| list in an inner block, then `drop(path)` | 882 | 212 |

## Inferred, not established

- That the source has this spelling, and all names. Another form that moves the path at the end may give the same code.
- The bodies in `harness/base` are stand-ins for the callees and are not compared.
- Sixteen codegen units are used.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
