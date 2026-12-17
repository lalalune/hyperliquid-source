# RE-002: match 17 std functions of node 115 from a ThinLTO std build, and correct 16 labels

- Component: foundation (allocation only). Every window is tagged `rust-std`, `rust-core` or `rust-alloc`; no first-party credit, no gate change.
- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Issues: #3929, #11390. Status: observation for bytes and references; inference where noted below.

## Question

Which functions were still uncompared between `0x5c67aa0` and `0x5cae3da`, the address range that holds most of std, and what are they?

## Result

17 newly registered windows, 4,286 bytes, 3,832 raw-equal, no difference outside relocation fields. All of them lie in
that range. Eight more functions that this build also matches were registered by other packets while this one was prepared
(`0x4753010`, `0x5c73150`, `0x5ca7750`, `0x5ca7760`, `0x5ca8920`, `0x5ca8a90`, `0x5c9b1c0`, `0x15bf6b0`); they get no credit here. The largest are `env::unix::setenv`
(720), `<&ExitStatus as Debug>` (617), `<Vec<u8> as Debug>` (490), the `setenv` closure (377), three `Option<ChildStd*>`
Debug copies (359 each), `process::Output` (344), `process::Child` (301) and `process::ExitStatus` (280). [census.json](census.json) lists all of them with every resolved reference.

The published std objects cannot supply allocating functions. `drop_in_place<std::io::Error>` is 206 bytes in the node,
206 in this ThinLTO build with the allocator shim, and 172 in the published `libstd`. `RawVecInner::finish_grow` is 130,
130 and 149. [std_sizes.py](std_sizes.py) prints these lengths.
Inference: the node recompiled std from its bitcode under ThinLTO with its allocator visible.

## Method

[build.sh](build.sh) compiles one safe program with rustc 1.95.0, ThinLTO, 16 codegen units and overflow checks, and
keeps the post-ThinLTO objects. `relmatch.py` compares each function with every uncompared unwind extent of the same length
and then resolves every relocation in node memory: the callee must equal the callee body of the build, data must be
equal and pointers are followed, imports must have the same name, and allocator calls must reach the registered jemalloc
entry. A window is registered only if all references agree and only one name is left. `_rjem_je_*` in the shim stands for
the `_rjem_*` symbols of the node.

No field value from the node is written into the source bodies; `census.json` records the decoded destination of each field
next to its outcome. The fields stay relocation fields, so this is not a linked or fully raw-equal result.

## Limits

- `census.json` keeps the equal-length candidates that were rejected, under `not_registered`, with the contradiction.
  Example: `0x475b9e0` has the code of `ExitStatus` Debug but prints `ErrorStack`.

## Corrected labels

[labels.json](labels.json) lists 16 registered windows whose name is contradicted by a callee, string or import, and whose
replacement name agrees in every reference. Examples: `0x5c9af20` was named after `begin_panic` and is `std::panic::resume_unwind`;
`0x5c4e0a0` was `AccessError` Debug and prints `LayoutError`; nine forwarders named after `rustc_demangle::DemangleStyle` reach
the IP address formatters or the `io::Error` Debug. Bytes, extents and dependency tags of these windows do not change. The three
older packets that registered them keep their original records.

## Replay

```sh
p=research/work-items/RE-002-node115-std-surface-link
python3 $p/census.py --verify
python3 $p/labels.py --check
d=$(mktemp -d)
python3 $p/census.py --build $d
python3 $p/census.py --reproduce $d
python3 $p/labels.py --audit $d
python3 $p/std_sizes.py $d
```

Needs rustc 1.95.0 for `x86_64-unknown-linux-gnu`, `c++filt` with Rust support, and no network. [offline.log](offline.log) holds the
output. Neither the node nor the built program is run. The harness is MIT; std is MIT or Apache-2.0.

Next: the other std fragments outside this range, and the 14-byte `0x16e06b0` group, whose dropped type is unknown.
