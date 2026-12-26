# RE-009 #3923 · Checkpoint reset inlining

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. New code is MIT. No registry, coverage or gate changes.

## Why the three-byte gap is misleading

The [checkpoint packet](../RE-009-node115-i3923-step2-b/README.md) asks what
keeps worker reset outlined on the exceptional path while retaining an inline
normal reset. In the same adapter, both worker reset calls cost 100 and get
the same threshold. Changing only the driver's global threshold cannot
separate these calls while these costs and call-site thresholds hold.

| Driver threshold | Complete bytes | Instructions | Worker reset calls | Exit reset calls |
| --- | ---: | ---: | ---: | ---: |
| 100 | 910 | 206 | 2 | 2 |
| 101, 110 | 1,036 | 236 | 0 | 2 |
| 111, 120 | 1,093 | 248 | 0 | 1 |
| Node #115 | 1,033 | 231 | 1 | 1 |

The exit reset costs 110. One call gets threshold 45 throughout. The other
gets the driver's threshold. At equality LLVM leaves the call in place.
The 1,036-byte variant therefore has the right *number* of reset calls
but the wrong callees. The 1,093-byte variants reproduce the original
unplaced object exactly. These five settings are experimental, not evidence
of the node's compiler flags. A remaining question is what changes the
relative cost or coldness of the two worker reset sites.

The target calls at offsets 0x3cc and 0x3f5 from 0x452aab0 resolve through
dynamic relocations to exit reset and worker reset respectively. The
[earlier unwind analysis](../RE-009-node115-i3923-step2-b/README.md)
establishes their cleanup context. The probe counts direct references to
those two reset implementations through the GOT. It does not infer that
other functions have no reset behavior.

## Reproduction

From the repository root, with Python 3.11+, Capstone and pyelftools:

```sh
p=research/work-items/RE-009-i3923-checkpoint-reset-inlining
python3 -B "$p/probe.py"
python3 -B tools/run_tests.py tests --only tests/test_abci_checkpoint_reset_inlining_115.py
```

The default replay checks the target, the three distinct compiler bodies,
the extracted LLVM remarks and the call counts. To regenerate the five
comparisons, use the [original offline setup](../RE-009-node115-i3923-step2-b/run.sh)
through its second adapter compilation (the queue always-inline step) or
reuse the first adapter directory from that packet's offline run. Use
the original Rust 1.95.0 toolchain, locked Tokio 1.53.1 graph, 64 dependency
codegen units and three adapter and driver units.

```sh
python3 -B "$p/probe.py" --rebuild work/i3923-step2-b/first
```

The rebuild compiles the driver in a fresh directory per threshold with
ThinLTO and no executable link. It reads the entire checkpoint STT_FUNC,
counts reset relocations at decoded indirect calls and compares the
compiler's decisions with [the recorded results](results.json).
[inline.log](inline.log) retains the four reset remarks per setting.
[threshold-100.bin](threshold-100.bin) and [threshold-101.bin](threshold-101.bin)
are unlinked compiler output. For 111 and 120 the input is the original
packet's compiler.bin. No captured executable or driver is run.
