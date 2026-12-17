# RE-002 (#3929) - small same-extent windows with literal evidence

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope

The three earlier harness same-extent waves
([wave 1](../RE-002-i3929-harness-same-extent-census/),
[wave 2](../RE-002-i3929-harness-same-extent-wave2/),
[wave 3](../RE-002-i3929-harness-same-extent-wave3/)) skipped every FDE
below 64 bytes, because a short body can agree with an unrelated function
by shape alone. This packet covers the 1,899 still-unregistered lower-half
`.text` FDEs below 64 bytes (count at the last generation), using the same
148 committed RE-002 harness builds plus this packet's own [harness](harness/)
(rustc 1.95.0, ThinLTO objects; crates that are workspace members of a
harness are excluded). The packet harness only instantiates serde_json
deserialization of alloy types (pinned like the sv2 harness of
RE-002-node115-thinlto-std-vendor-census) so that their `expecting` methods
are emitted.

## Rule

A target FDE is admitted only when a same-length object function exists
such that:

1. every byte outside the relocation fields is equal to the target;
2. it has at least one relocation, and every relocation is
   `R_X86_64_PC32` to non-executable object data that carries no
   relocations of its own (so bodies that call or jump to code, use the GOT
   or TLS are never admitted);
3. the referenced object data (to the end of its section, cut at NUL for
   merged strings, at most 128 bytes) is byte-equal to the target bytes at
   the address decoded from the target displacement;
4. all passing candidates classify to one crate; and
5. the target references no first-party panic Location.

The referenced data is the identity evidence: a `write_str` literal
(`Debug`/`Display` of a unit error type, a serde `expecting` text) or the
16-byte `TypeId` constant of a `core::error::Error::type_id` instance.
`census.json` stores each referenced byte string and its target address;
`census.py --verify` re-checks them against the target without the
harness objects.

## Results

| Measure | Windows | Bytes |
|---|---:|---:|
| Registered (all relocation-qualified, 0 raw-equal) | 83 | 1,997 |
| Raw-equal bytes inside them (outside PC32 fields) | | 1,640 |

By length: 54 x 25 B `write_str` stubs, 19 x 14 B `type_id`,
3 x 13 B `Error::description`, 3 x 42 B and 4 x 54 B two-literal enum
`Debug` bodies. By crate: core 28, hyper 20, serde_core 10, http 10,
hyper-tls 4, alloy-primitives 4, alloy-rpc-types-eth 3, jsonrpsee-types 2,
lz4_flex 1, chrono 1. Every window has component `foundation` and a
dependency tag (`vendored-crates` or `rust-core`); none is first-party
credit.

Negative results (all in [offline.log](offline.log)): 768 of the 1,899
small FDEs have a same-length candidate; 672 have no candidate that passes
the literal rule and 13 are rejected because passing candidates classify to
more than one crate (axum/core, serde_core/serde_json, alloy-eips or
alloy-eip2930/ethers-core, alloy-consensus/serde_core,
http-body/http-body-util). The one-crate rule is deliberately conservative:
for example `struct Withdrawal` is emitted by both alloy-eips and
ethers-core, and the literal cannot tell them apart.

## Limits

- The windows are relocation-qualified, not raw-equal: the PC32 fields
  differ because the harness link places literals elsewhere. No target
  displacement is written into any body.
- `target_copies` counts accepted targets that share one candidate symbol
  set. Such copies (for example four `hyper::error::TimedOut` Debug
  stubs) are attributed to the crate only, not to a crate instance or
  version: the node links both vendored crates and `z_forks` forks of
  some of them (for example hyper), and equal code plus equal literal does
  not tell them apart.
- A generic literal (`struct Helper`, `an array of length 2`) proves the
  code and the text, not which visitor type instantiated it; the label
  names the harness symbol that produced the body.

## Offline replay

Harness objects come from the committed harness directories listed in
`census.json` (`builds`), each built with
`RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu`;
the `*.rcgu.o` files of each build are passed as `--build LABEL DIR HARNESS`.
The exact command line, digests and the registration and overlap checks are
in [offline.log](offline.log). Without the objects:

```sh
python3 research/work-items/RE-002-i3929-harness-small-fde-census/census.py --verify
(cd research/work-items/RE-002-i3929-harness-small-fde-census && sha256sum -c MANIFEST.sha256)
```
