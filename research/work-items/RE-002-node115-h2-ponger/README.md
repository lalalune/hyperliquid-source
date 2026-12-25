# RE-002 #11389 · HTTP/2 keep-alive: `Ponger::poll` in hyper and in the node's hyper fork

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`, dependency `vendored-crates`.
No first-party credit, no gate change.

**Question.** Which source and build settings give the two 4,439-byte functions at `0x2e65fc0` and `0x2e83070`?

| Start | Bytes | Raw-equal | Source |
| --- | ---: | ---: | --- |
| `0x2e65fc0` | 4,439 | 3,885 | hyper 0.14.29 (`z_vendor/hyper`), [vend](vend) |
| `0x2e83070` | 4,439 | 3,886 | hyper 0.14.16 with the node patch (`hyper-fork`), [fork](fork) |

Both are complete FDEs and equal in all 3,879 bytes outside the relocation fields.

## Observations

- The two bodies are the same outside relocation fields. Their `proto/h2/ping.rs` panic locations tell them apart: every one at
  `0x2e65fc0` names `z_vendor/hyper/src`, every one at `0x2e83070` names `hyper-fork/src`, with the lines and columns of the matching probe.
  Each probe scores better on its own address ([offline.log](offline.log); a lower score is better).
- The probes pin the versions of `RE-002-node115-data-objects/versions.tsv` (tokio 1.53.1, h2 0.3.26, bytes 1.11.1) and
  tracing 0.1.41 with the `log` feature.
- `Ponger::poll` calls `h2::share::PingPong::poll_pong` (`0x17a5fd0`). With cargo's default 16 units for `h2`, that function is 204 bytes,
  and `Ponger::poll` is 4,656 bytes. With 12 units it is 461 bytes, and `Ponger::poll` has the node's 4,439 bytes. The unit count of the
  probe crate does not matter (1 to 40 tried).
- Of 280 references, 168 refer to the same thing in the node, 30 to the same function or panic site in another copy, and 82 (writable data,
  GOT slots, the unwinder) are not settled. A constant is compared over the width of the operand that reads it, because its neighbours differ.

## Assumption and gaps

- `codegen-units = 12` for `h2` is a device of this harness, chosen for the inlining it gives. It says nothing about the node's own
  setting: the node's crate graph is larger and its units are divided differently.
- `tracing::__macro_support::__is_enabled` is 409 bytes in the probe and 413 bytes at `0x5cffdc0`, and `<f64 as Display>::fmt` is 50
  against 52 bytes at `0x1688740`. Those callees are not claimed here.
- Exception tables are not compared.

## Replay

```sh
p=research/work-items/RE-002-node115-h2-ponger
python3 $p/census.py                        # rechecks the stored records and reference addresses
for q in vend fork; do
    (cd $p/$q && cargo +1.95.0 fetch --locked || true)   # fork needs hyper-fork, which build.sh makes from the crate cache
    bash $p/build.sh work/ponger-$q $q 16 12
    python3 $p/census.py --scan work/ponger-$q $q 16 12
done
python3 $p/census.py --select 'work/ponger-*.pkl'
```

`fork/hyper-fork.patch` is the patch of [RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/), unchanged.
Nothing that is compiled here is run. Next step: `h2` `Connection::poll` at `0x151d0f0` with the same pins.
