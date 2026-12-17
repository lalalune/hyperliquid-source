# RE-012: What source does the startup replica height scan of node #115 come from?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: **partial**. Neither function is a byte match, no window is
  registered for them and no gate changes.
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

[probe/node/src/startup.rs](probe/node/src/startup.rs) compiles to nearly the target's code:

| Function | Target | Model | Instructions aligned and equal |
| --- | ---: | ---: | ---: |
| `0x595b1a0` scan, startup.rs:364 | 882 B | 866 B | 193 of 212 |
| `0x595b520` one directory, startup.rs:376 and 384 | 1,818 B | 1,807 B | 407 of 415 |

"Aligned" compares mnemonic and operands in order, ignoring branch targets and
rip-relative displacements. Where an aligned instruction has a compiler
relocation, its target operand is resolved: 22 and 40 of them, each leading to
the expected function or import.

The scan lists `{root}/data/replica_cmds`, takes the newest five directories and
returns the largest height that was read without error. One directory's height is
the name of its newest file not ending in `.lz4`, plus that file's line count.
The addition saturates.

## Corrections to RE-008-replica-cmds-last-height-115

- "no end heights found" prints the list of per-directory results, not the path:
  its argument is formatted by the `Vec<Result<u64, Error>>` Debug at `0x5b3e6e0`.
- Part of the "non-zipped" filter is in `0x595b520` itself: it skips names that
  end in `.lz4` (`0x459e84`).

## What still differs

- Scan: placement and duplication of one exit block.
- Directory: the file-name fallback is a branch in the target and a select here.

These did not remove the differences: other source forms of the maximum, the
tail and the fallback; nested helpers and cold arms; 1, 2, 4, 16 and 32 codegen
units; debug levels; opt-level 2; incremental; `panic=abort`; debug assertions.
`records.json` lists every differing hunk.

## Limits

The source is an inference from code shape, literals and three Locations
(364:19, 376:21, 384:19). Names not in the binary are chosen here.

Library helpers from the same build that do match are in
[RE-012-node115-startup-end-height-helpers](../RE-012-node115-startup-end-height-helpers/).

## Reproduce

```sh
./build.sh OUT && python3 verify.py --objects OUT --check
```

Five one-byte changes to the target (take five, Ok tag, maximum, saturation,
path component) each lower the aligned count.
