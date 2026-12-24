# RE-012 #3927, dec24 wave 22: end height of the newest replica_cmds file (1 FDE, 1,818 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x595b520` (node-runtime, 1,818 bytes) equals one compiled function outside the relocation fields, over its
  complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

This closes the function that `RE-012-node115-replica-cmds-mapper` and `RE-012-node115-startup-end-height-rebuild` left
partial. The stand-in crate `harness/base` comes from the second packet.

## Observed

- The function lists the dated directories below its argument and takes the last. In it, it takes the last file that does
  not end in `.lz4`. The file name is parsed as `u64` and the line count of the file is added, saturating.
- If the path has no normal last component, or the component is not UTF-8, the whole path is parsed instead.

## Method

Both earlier packets had one open difference at the file name: #115 branches on the UTF-8 result, their models select
the fallback. The branch survives if the chosen name is passed on by reference, so that it is still in memory when the
helpers are inlined. Size and share of equal instructions, measured on the scratch version of this harness:

| Form of the name | Size | Ratio |
| --- | ---: | ---: |
| name with fallback, parsed directly (earlier packets) | 1,807 | 0.981 |
| optional name, `unwrap_or(path)`, parsed directly | 1,814 | 0.944 |
| the same, bound to a local and passed by reference | 1,818 | 0.954 (`rsi` and `rcx` swapped) |
| `as_ref().unwrap_or(&path)`, passed by reference | 1,818 | equal |

## Inferred, not established

- That the source has this spelling, and all names. Another form that keeps the name in memory may give the same code.
- The bodies in `harness/base` are stand-ins for the callees and are not compared. `filler!` only keeps shared
  formatting code out of line.
- Sixteen codegen units are used. The size is also right at 2, 4 and 8. With one unit the function is inlined.

## Not matched

The caller `0x595b1a0` (882 bytes) is in the harness and gives 866 bytes: #115 has a second copy of the path drop and
the return after the first error. About 55 forms of the caller did not change that. It is not registered.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
