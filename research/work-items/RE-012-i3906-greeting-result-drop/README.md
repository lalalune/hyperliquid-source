# RE-012: Destructor of the ABCI greeting decode result (0x26aa030)

- Component: `transport` (drop glue, dependency `rust-core`); found by `foundation-p03` on issue #3906
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: one window equal outside its relocation fields, from source compiled here.
  Static analysis and compilation only; neither the captured binary nor the probe is run.

## Answer

`0x26aa030` (267 bytes, a complete FDE) is `drop_in_place::<Result<Greeting, DecodeError>>`, the value the
limited typed decoder of `net_utils` returns. Its only caller is `0x26ff1dc`, inside
`node115-i3911-limited-decode-26fe940`. [RE-012-node115-transport-abci-decode](../RE-012-node115-transport-abci-decode/README.md)
had already named it the result destructor. This packet compiles it.

The probe in [probe/](probe) is a copy of the probe of
[RE-012-node115-node-runtime-rejection-task](../RE-012-node115-node-runtime-rejection-task/README.md), with one
crate added, [probe/decode](probe/decode/src/lib.rs). It holds the greeting layout of that packet
and `bincode_fork::DecodeError` from `src/bincode-fork`. The other crates are not changed.

## What the body shows

- `Err` is the niche `0x8000000000000005` of the first word of the greeting. The five forms after the state
  form take the values below it, so the greeting has six forms, as the earlier packets said.
- In the error, tag 15 (`Io`) frees the `io::Error` at +0x18 by calling `0x26ae520`. Tag 16 and tags below 15
  own nothing. Tag 17 (`OtherString`) frees the string at +0x10.
- In the hash at +0x18, the vector form frees two vectors of 72-byte elements inline. The map form calls
  the pair drop `0x26b7430`. The boxed form frees 0x1830 bytes.

## Codegen-unit conditions (inference, from the experiments below)

The body is equal only when the drop is compiled in a codegen unit where the pair drop, the greeting drop and
the `io::Error` drop each have other users, so that none of them is inlined into it. In the node the greeting
drop `0x26b1a50` also calls `0x26b7430`, and `0x26ae520` has other callers, so this agrees with the target.
The probe gets these conditions as follows. Each module of `decode` is padded with unrelated filler functions,
because rustc merges small codegen units in a non-incremental build. The other users are `message_drops`,
`io_drops`, `pair_drops`, `tree_drops` and `other_maps`.

Steps that did not give the body. They have no committed log and are recorded so they are not repeated:

| Probe | Result drop |
| --- | ---: |
| result drop in the `node` crate, called directly | inlined into its caller |
| same, through a function pointer | 66 bytes, greeting drop called out of line |
| own crate, one module | 487 bytes, everything inlined |
| own crate, separate modules, no other users | 771 bytes |
| `-Zshare-generics=yes` | 1,126 bytes |
| greeting and pair users in the unit, no `io::Error` users | 443 bytes, `io::Error` drop inlined |
| a seventh greeting form | 267 bytes, one byte differs (niche `...06`) |

## Callees

[callees.py](callees.py) prints where each relocated field points in #115 (see [offline.log](offline.log)):
`_rjem_sdallocx` three times, `0x26b7430` for the `SignatureMaps` drop of the probe and `0x26ae520` for the
`io::Error` representation drop. Both are already registered. The pair drop of the probe is the 362-byte form,
not the 264-byte form at `0x26b7430`, so that callee is not reproduced here.

## Credit

One new window, 267 bytes, registered in
[research/byte-windows/i3906-greeting-result-drop.json](../../byte-windows/i3906-greeting-result-drop.json) as
`transport` with dependency `rust-core` (drop glue of a first-party type). The census of the 3-unit build also finds 1,812
other equal bodies in the probe build. All are already registered and are not counted again.

## Reproduce

```
bash research/work-items/RE-012-i3906-greeting-result-drop/build.sh BUILD
python3 research/work-items/RE-012-i3906-greeting-result-drop/census.py --verify --rebuild BUILD/7/target/release/deps
```

`census.py --verify` without `--rebuild` checks the committed body against #115 and needs no build.
