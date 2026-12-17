# evm-rpc: the JSON-RPC server trait, rebuilt with the published crates

This packet holds a clean-room `#[rpc(server, namespace = "eth")]` trait with the 26
core `eth_` methods of node #115 (names, order and parameter names read from the
binary) and opaque method bodies. It is built with the published jsonrpsee 0.26.1
macro, serde 1.0.229, serde_json 1.0.152, alloy-rpc-types-eth 2.1.1,
alloy-primitives 1.6.1 and alloy-eips 2.1.1. The compiler is rustc 1.95.0 with
ThinLTO, 16 codegen units and overflow checks. 1.97.1 gives different layouts.

## Result

110 functions (72,271 bytes) of node #115 equal a function of this build at the
same length, outside relocation fields. 72 of them (57,471 bytes) are registered here. The other 38 were already registered
and get no new credit: `0x16b3d20` and `0x16ba380`, plus 36 registered by other packets
while this one was being built (most by the #3924 eth-rpc JSON writer packet, and three
ParamsObject readers). `0x2674270` and `0x26742c0` were registered as orderbook
first-party code. They are alloy's `Index` visitor closures, so this change retags them as
that dependency. Our records keep all 110 as evidence.

| owner | functions | bytes |
|---|---:|---:|
| evm-rpc (first-party) | 10 | 27,798 |
| vendored-crates:serde_json | 26 | 17,455 |
| vendored-crates:alloy_rpc_types_eth | 11 | 4,690 |
| vendored-crates:hashbrown | 6 | 2,272 |
| vendored-crates:jsonrpsee_types | 3 | 1,494 |
| rust-core | 5 | 1,247 |
| vendored-crates:serde_core | 4 | 1,172 |
| vendored-crates:jsonrpsee_core | 6 | 882 |
| vendored-crates:alloy_primitives | 1 | 461 |

The first-party part is 10 named-parameter readers. In them the visitor
that the macro derives for this trait is inlined into serde_json's
`deserialize_struct`. Their `from_trait` entry points and the drops are generic
code. They are tagged as dependencies, as the registry already tags the
same bodies elsewhere. Owner fix in this change: `0x2745310`
(AccountOverride field visitor) is alloy code, not evm-rpc.

`verify.py` checks all 1,803 relocation fields against the target:

| result | fields | meaning |
|---|---:|---|
| equal | 1,324 | the same code or data is there, checked recursively (strings, jump tables, vtables, panic locations) |
| open | 254 | a symbol this build has no body for (std, jemalloc, libc) |
| differs | 225 | a callee this build compiles to other bytes than the target has |
| wrong | 0 | data that is not what the target has |

So these are body matches with checked references, not a full link: only 10
functions (3,057 bytes) have every reference equal.

## serde_json release

Panic locations in `serde_json/src/read.rs` are lines 570 and 662 in the target.
Those lines hold the same statements in releases 1.0.140 to 1.0.152. They moved in
1.0.153. The target also contains `z_vendor/zmij`, which serde_json uses from 1.0.147.
With 1.0.154 the code bytes were the same, but 31 functions had a wrong location.
With 1.0.152 none has. 1.0.147 to 1.0.151 were not built.

## Limits

* The method bodies are placeholders. Nothing here says what a method does.
* 22 functions have more than one equal instance in this build. The
  ParamsObject readers among them are named from their callers in the target's
  method table. The others say `one of N equal instances`.
* Not matched: the `eth_call` reader `0x1f82690` (6,175 bytes in the target, 5,946 here), the
  request polls, `MethodResponse::response::<T>` (2,500 bytes in the target,
  2,531 here) and `ParamsSequence::next::<T>` (3 bytes longer here).
* Three more functions (`0x299db20`, `0x2a32520`, `0x2a330e0`) matched only with
  other dependency versions. They are not claimed.

## Reproduce

```
sh build.sh NEW_DIRECTORY
PYTHONPATH=. python3 extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_api-*.rcgu.o' OUT $(cat addresses.txt)
python3 verify.py
```

Run the last two from the repository root with the packet's paths. Two builds in
different directories gave identical `objects.bin` and `objects.json`. `verify.py` needs no
build. Its four controls edit our compiled data, and each one loses functions.
