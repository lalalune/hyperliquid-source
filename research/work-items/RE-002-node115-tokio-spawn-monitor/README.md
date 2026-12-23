# RE-002 #11389. Tokio spawn for the 80-byte plain monitor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates, Tokio 1.53.1.

The [worker survey](../RE-001-node115-foundation-worker/) traces
0x15c94a0 to the plain monitor, multi-thread allocation at 0x16023f0
and poll at 0x15ec6e0. This packet compares the complete 511-byte
spawn FDE. The [receive probe](../RE-002-node115-tokio-spawn-cse/)
emitted 679 bytes, or 678 with an additional LLVM pass. This
[probe](probe.rs) uses ordinary Rust ThinLTO and no extra LLVM pass.

## Result

Four of five 80-byte jobs produce the same [compiler section](bodies.bin).
Their 426/511 direct bytes and 424/424 non-field bytes improve on
225/511 and 223/431 in the [wave 3 census](../RE-002-i3929-harness-same-extent-wave3/).
The [records](records.json) include both lists of raw differences.
Fields remain unplaced. No captured bytes are inserted.

The successful sections store the task ID pointer at rsp+0x68 and
copy the future at rsp+0x78. The fifth variant, a boxed callback
paired with seven machine words, reproduces the previous compiler
bytes exactly. It stores the pointer at rsp+0x10 and copies the future
at rsp+0x20. The native TLS load consequently occurs at a different
position from that negative.

The previous report carried 20 four-byte fields. The recompiled
negative has those exact fields and an additional GOTTPOFF at +124,
which the target instruction fails to relax. All four successful
sections instead place the TLS field at +136. The next six fields
move by twelve bytes, and the remaining fields retain their offsets.
The 87 excluded bytes consist of 21 four-byte compiler fields plus
the three bytes of a register-preserving initial-exec to local-exec
rewrite. The checker validates both instruction encodings and the
native TLS displacement -0x1130. It rejects every individual literal
bit flip, field omission and TLS instruction byte flip.

Closure drop references at +174, +436, +460 and +493 all reach
0x15bd700. The compiler drops are 321, 325, 374 or 477 bytes against
481 in #115. The two dispatch calls at +373 and +392 lead to
0x16023f0 and 0x15e6b60. The earlier worker evidence supplies the
monitor interpretation. These probes reproduce a spawn layout
only. They leave the closure implementation, nested callees, final
placement, exception data and full ELF open.

## Offline reproduction

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and the original locked
P01 dependency build described in the
[seven-case replay](../RE-002-node115-tokio-spawn-cse/#offline-replay).
Run its preparation and Cargo build through the point where `$dir`
contains `harness/Cargo.lock` and `target/release/deps`. This replay
requires no standalone LLVM tools.

```sh
set -eu
here=research/work-items/RE-002-node115-tokio-spawn-monitor
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/rebuild.py" "$dir"
```

The [checker](rebuild.py) uses the existing spawn field checks,
Rust opt-level 3, overflow checks, 12 codegen units, saved compiler
sections and ThinLTO. The [log](offline.log) records two fresh probe
compilations in separate directories. Neither the node nor the
probe runs.
