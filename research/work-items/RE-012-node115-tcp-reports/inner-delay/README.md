# RE-012 #3911 | Does the separate listener retry poll use the same LU future?

Transport caller, Foundation delay. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 20ce105bdc838db2f919d7d24ff340224de99dc8. ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Results](results.json) replace the 772-byte [negative](../../RE-012-node115-listen-bind/) at 0x5a2f760 with 784 placed bytes. Replay pins the original negative and reproduces the adjacent caller's original object code.
- Test results: Four offline tests passed. Both independent objects match. Only the intended FDE and layout hit for each body. Rejected 36 single-field shifts, 1057 individual byte flips, incorrect call destinations and swapped dispatch tables.
- Runtime logs: [Offline checks](offline.log). Synthetic timer only. No captured execution or networking.

## Reproduce

Prepare both locked Tokio 1.52.3 builds following [getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
From root with rustc 1.95.0, edition 2024, -O, --crate-type=lib --emit=obj for comparisons

```bash
p=research/work-items/RE-012-node115-tcp-reports/inner-delay
rustc +1.95.0 --edition=2024 -O --test "$p/inner.rs" -o work/inner_test
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
work/inner_test --test-threads=1 | sed '$d' >>"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and scope

Exposing the [existing async move block](../delay-poll/loops.rs) as a
standalone future emits both the split caller and callee. Outer tag +144
selects the signed-zero bypass or passes self+16 at 0x5a2f59e. The
inner tag at relative +120 therefore aliases outer +136. The second
call at 0x5a5fd20 uses +0x998 and tag +0xa10, following three copies
of 1.0 from 0x454ea0 and 0x4592b0. Both test AL for pending.
The timer constructor and poll, release and two drop bodies are checked
against prior compiler images. Location bindings use LU and core target
descriptors. Runtime externs remain ABI projections. No masks, only
object relocations, including both four-entry tables.

Controller candidate in [placed.hex](placed.hex), decoded byte offsets.
Replace node115-fp-listen-bind-5a2f760 at offset 0, 719 raw equal,
784 placed. Outer 0x5a2f550 at offset 784, 228 raw equal, 273 placed
is a cross-check only. No dependency, LSDA, scheduling, full listener
or milestone credit. Next isolate the accept error path before the
one-second retry.
