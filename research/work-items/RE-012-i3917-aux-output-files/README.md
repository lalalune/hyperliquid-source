# RE-012 · #3917 · Opening the auxiliary output files

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE, `0x51cf360..0x51d0f70`. Addresses are ELF VAs. Static comparison
only. No captured executable ran. No gate change.

The #3917 bridge list names this function, but its panic location is
`node/src/aux.rs:262:13`. It is registered as `node-runtime` and adds nothing to
bridge.

## Result

All 6,412 bytes outside the 193 relocation fields are equal, and 6,434 of 7,184
are equal raw. The 396-byte exception table is equal.

## Observations

What the function does was established by [interpreting it](../RE-005-node115-bridge-request-mutation/ledger-recorder-constructor/)
and by the [output flag packet](../RE-012-node115-aux-output/). The exact body agrees with both:
eight optional writers in one of three modes, an EVM writer or three RPC tables,
two optional samplers, an optional state writer and the replica bucket check.

New from the exact body:

- The fills flag is tested twice in the source. One test for both the fills and
  the TWAP writer gives a different body.
- The result is one literal. Its fields are evaluated in the order writers, EVM,
  empty vector, two samplers, state writer, block, replica. With that
  declaration order the compiler itself puts each field at its target offset.
- The database directory helper `0x57c4420` takes its configuration by value.
  A reference leaves a drop in this function and one more landing pad.
- Dropping the rows of order statuses, misc events, HIP-3 updates and writer actions may
  unwind. Dropping the rows of trades, fills, raw diffs and TWAP statuses cannot.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-012-i3917-aux-output-files
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds of [probe.rs](probe.rs) and
requires equal output. It checks the type, addend, symbol and destination of each
field, the GOT slots, the import, the PLT stub of the unwind call, thirteen
strings and templates, the panic location and the exception table. It rejects
every single-byte flip, each omitted or redirected field and a truncated body.
[Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- The row types are stand-ins. Only the calls to their drop functions are compared. Those
  functions and the other callees have windows of their own and get no new credit.
- The panic location is pinned in the target. The probe has its own file and line there.
- The [file writer](map/src/lib.rs) layout is partial. Field and type names are ours.
- The probe is not linked into a runnable program and has no behaviour tests.
