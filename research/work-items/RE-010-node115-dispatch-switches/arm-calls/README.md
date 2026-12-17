# RE-010 #3924 • Inner handler entry through call

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 22a9a9523f61cab93c84bd18ac4684c79f959220. Static non-UI comparison.

## Reproduce from repository root

Python 3, Capstone 5.0.7 and rustc 1.95.0 (59807616e). The reply-release
harness builds src/action-dispatch/src/dispatch.rs twice with edition 2021,
opt-level 3 and overflow checks. No Cargo resolution. Only synthetic tests run.

```sh
q=research/work-items/RE-010-node115-dispatch-switches/arm-calls
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/replay.py"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Observations

The parent compared argument instructions after stack renaming. This replay
checks unmasked bytes from the 91 non-noop entries to the first call per
router. Parent arms.tsv pins observed table, call and destination relationships.
FDEs [0x2bdbaa0,0x2bdcb65) and [0x55f99b0,0x55faa79) use tables
0x60a360 and 0x927b08. Tag 63 splits at its conditional jump. Tag 91
jumps into the deposit continuation counted under 62. All 92 spans in each
image are disjoint. spans.json records ELF VA, file offset, Rust function
offset, raw, placed and target hex. Placement uses the observed entry
and S+A-P on emitted RELA operands only, including GOT slots for indirect
calls. Each altered exact span and each one-byte binding shift fails equality.

| Router | Rust / target extent | Exact spans | Exact bytes |
|---|---|---|---|
| direct | 4173 / 4293 | 82 / 92 | 2807 |
| timed | 4177 / 4297 | 82 / 92 | 2808 |

Separately placing the call instructions matches 89 distinct external
sites per router for 90 tags. The recursive call has no ELF relocation.
Stack placement differs for 41, 47, 63 and 74. Local displacements remain
unadjusted for 52, 61, 63, 64, 75 and 91. Results depend on target layout,
exclude bypass tails and do not establish callee bodies, full function or
ELF identity. No registration or gate requested. Next resolve local branch
destinations including guarded error materialization.
