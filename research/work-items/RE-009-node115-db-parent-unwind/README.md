# RE-009 #3910 · Core hub cleanup on parent preparation failure

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Before](before.log) at 75b2b72e8151d2333f343a14fb4e436838cfdd5f,
replayed on 4a16b1b7248dfe4655bb7b0df81c4dca7c7ed4e7.
The [hub fixture](../RE-009-node115-db-hub-ownership/hub.rs) tested a
missing shard during collection and a separate parent failure. Which
objects are live when preparation fails **before** collection?

## Evidence

Change types: non-ui

Proof of change: [Trace](trace.log) decodes the call-site table at
37c9c4 for the core constructor FDE [4e33ef0,4e342a5). Addresses are
hex ELF VAs. The input stays in RBX. The cleanup depends on when the
stack slot at RSP+28 changes meaning.

| Throwing call | Landing pad | First cleanup |
| --- | --- | --- |
| Build-mode Once 4e3417e | 4e34222 | Input only |
| Format 4e33f81 or 4e33fbc, or its unwrap 4e341a8 | 4e34255 | Capacity at +28, pointer at +30 |
| Parent helper 4e33fdc via 64e0028 → 15020f0 | 4e3423b | Capacity in RBP, pointer in R15 |
| Unwrap 4e341d4 after nonzero helper result | 4e34240 | Indirect error drop, then RBP/R15 cleanup |

At 4e33fe5 a nonzero result skips shard setup and collection at 4e3401d.
4e341b0 overwrites +28 with the error word. 649d948 resolves to
db/src/db_hub.rs line 25 column 38. On unwind 4e34243 reloads that word
and 4e3424b calls through its first table entry. The path survives in
registers, so the error word never serves as a path capacity. Both
capacity checks skip deallocation on zero and converge at 4e34289.

4e3428c calls 4e521d0 on the input. NEG followed by JO and JAE skips
the home free for 0x8000000000000000 and zero respectively. All three
routes tail-jump with input+18 to 524daa0. The loop decrements each
directory count and calls 64e2100 → 1697d00 only on zero. This supports
release of the input leases even if no shard opened. A second unwind
at the error drop or input drop instead selects 4e3424f or 4e3429f
(action 1), both reaching the destructor-panic diagnostic via 64df4c0.

Test results: Nine call sites checked, five single-bit table corruptions
rejected after digest validation, same output under Python 3.12.3 with
and without -O. [Independent probe](probe.rs) uses the locked database
crate and a regular file blocking the parent. It checks drop order,
reacquisition and a surviving second owner against an injected helper
unwind and successful nested creation. The two caught panics are expected.

Runtime logs: [Static records](trace.log), [Rust fixture](after.log).
From repository root after make index fde-index, run

```sh
set -eu
p=research/work-items/RE-009-node115-db-parent-unwind
t=work/parent3910
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 --version
cargo +1.95.0 build --offline --locked --quiet --target-dir "$t" --manifest-path src/node115-db/Cargo.toml
rustc +1.95.0 --edition=2024 --extern node115_db=$t/debug/libnode115_db.rlib -L dependency=$t/debug/deps "$p/probe.rs" -o "$t/probe"
"$t/probe" "$(mktemp -d "$t/fixture.XXXXXX")"
for opt in '' -O; do
  python3 $opt "$p/trace.py" > "$t/replay"
  cmp "$p/trace.log" "$t/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only selected instructions are printed after full FDE disassembly.
The fixture marks ownership transitions, substitutes a local error and
stops at collection. No captured execution, object comparison, masks,
native database behavior or gate claim. Next resolve the dynamic error
drop target from the parent wrapper's allocation.
