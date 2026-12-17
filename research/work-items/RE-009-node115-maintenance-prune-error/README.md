# RE-009 #3923 · Who owns a failed daily checkpoint prune?

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `c3d6659cdce9b476be3652837e606af495080d1e`, unchanged
component at `5c03735e278e53d954361ab5686127631f058399`.

## Evidence

[RE-015](../RE-015-evm-prune-policy-115/README.md) already identified
the warning suppression bytes and recorded the exception sites. The
[dispatcher](../RE-009-node115-abci-maintenance-identity/README.md)
left the entire handler external. This check joins the cold configuration
lookup and warning to the same two-stage cleanup and implements that
policy in `src/node115-abci/src/engine/maintenance.rs`.

* Linked ELF VAs in [windows.log](windows.log). At 0x4d98e7d the call
  through 0x64e9550 resolves to 0x38c56f0. Zero skips the handler.
  Otherwise RAX passes in RDI to 0x1564120 and spills at [rsp].
  The diagnostic at 0x442eed identifies `prune_evm_checkpoints_if_tarred`.
  RCX at the warning call resolves through 0x63fe570 to the 13-byte
  `base/src/u.rs` and line 665 column 9, distinct from the archive warning.
* RBX through 0x64e0918 names 0x64f06c0, initialized by 0x17785f0
  ([STATIC_CONFIG](../RE-015-global-constants-crate-115/README.md)).
  A nonzero +0x50 dword takes 0x15641cd, calling 0x5c87d50 with
  state address, ESI 1 and table 0x6411220. Normal return rejoins
  directly at the +0x48 byte load. Only 19 and 20 jump over 0x150b310.
  Both routes reload the spilled pointer and call vtable slot zero.
* The LSDA entries at 0x17a5a1 and 0x17a5ac cover warning and
  initialization respectively. Both land at 0x1564203, reload the same
  pointer, call slot zero at 0x156420d and resume at 0x1564212.
  The outer entry at 0x376170 lands at 0x4d98f59, releasing the task
  with a locked decrement and conditional slow call before resuming.
  Thus even a failed lookup releases the owned error before the task,
  assuming the inferred destructor returns. Nested failure is separate.
  [check.py](check.py) decodes these selected entries using the FDE and
  LSDA coordinates in `work/index/node-115-fde.tsv`. Text file offsets
  subtract 0x1000, data.rel.ro subtracts 0x2000, LSDA uses VA directly.

## Reproduce

From repository root after `make index fde-index`, Python 3.12.3,
GNU binutils 2.42, Rust 1.95.0 with the component's locked dependencies.
Only static reads and independent local code tests.

```sh
p=research/work-items/RE-009-node115-maintenance-prune-error
b=artifacts/node/115/hl-node
python3 "$p/check.py"
for pair in '0x4d98e7a 0x4d98e9c' '0x1564120 0x1564145' '0x1564174 0x156417b' '0x15641a7 0x156421d' '0x4d98f59 0x4d98f7a'; do
  set -- $pair
  objdump -wMintel -d --start-address=$1 --stop-address=$2 "$b" | sed -n '/^ [[:xdigit:]]\+:/ {s/ <.*//;p;}'
done | diff - "$p/windows.log"
(cd src/node115-abci && cargo +1.95.0 test --locked --offline --test evm_maintenance)
(cd src/node115-abci && cargo +1.95.0 test --locked --offline)
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline results](offline.log) retain test output excerpts. Four focused
tests passed before, six after. An intermediate case incorrectly set
`fail_after=false` while expecting an error. Setting it true exercises
simultaneous archive and prune failures. Full component 98 passed,
one host LZ4 test ignored. The tag test covers 256 arithmetic inputs
without assuming all are valid names. Six in-memory bit flips rejected
after authentication cover call displacement, gate, location and three
landing offsets. No target execution or masks.

The Rust hook returns Some for a supplied AwsName. None preserves delegation
to the existing external error handler for the comparison probe. It is
an adapter choice, not a native sentinel. Rebuilding that prior probe with
`cargo +1.95.0 build --lib --locked --release --offline --manifest-path research/work-items/RE-009-node115-abci-maintenance-identity/probe/Cargo.toml --target-dir work/maintenance-build -j4`
was blocked by uncached chrono. No new compiled comparison, helper or
vtable identity, filesystem behavior or progress gate claimed. Next,
trace the height bounds passed from 0x38c56f0 to the checkpoint filter.
