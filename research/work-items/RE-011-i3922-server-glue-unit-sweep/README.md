# RE-011 · jsonrpsee response drops and parameter-reader generics from a unit sweep of the server-glue harness (#3922)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

Eleven uncompared `.text` FDEs now have a same-length compiled comparison window, each equal outside
relocation fields (4,081 B, 3,779 B raw-equal, 11 distinct bodies). All are upstream generics or drop
glue: no first-party credit, no gate change. Types are those of the harness instance; an equal body
does not prove the node's type parameters.

| Start | Bytes | Harness symbol | Dependency | Component (caller) |
|---|---:|---|---|---|
| `0x22f9780` | 152 | `drop_in_place::<jsonrpsee Response<FeeHistory>>` | rust-core | evm-rpc (`0x22d7a70`) |
| `0x22fa120` | 126 | `drop_in_place::<ResponsePayload<Bytes>>` | rust-core | evm-rpc (`0x22d7030`) |
| `0x2312740` | 218 | `drop_in_place::<Response<String>>` | rust-core | evm-rpc (`0x22d16f0`) |
| `0x2314960` | 110 | `drop_in_place::<ResponsePayload<String>>` | rust-core | evm-rpc (`0x22d16f0`) |
| `0x267de70` | 520 | serde `VecVisitor<T>::visit_seq` | vendored-crates | evm-rpc (`0x1e37200`) |
| `0x29fe120` | 641 | ruint `Uint::from_str` | vendored-crates | evm-rpc (`0x29fee40`, Uint deserialize) |
| `0x2a32520` | 638 | hashbrown `HashMap::insert` | vendored-crates | evm-rpc (`0x1e24360`) |
| `0x2a330e0` | 599 | hashbrown `HashMap::insert` | vendored-crates | evm-rpc (`0x1e24a40`) |
| `0x2a32b00` | 407 | hashbrown `HashMap::insert` | vendored-crates | evm (revm `load_accounts` `0x2668560`, `0x2668a20`) |
| `0x173e530` | 323 | serde `SerializeMap::serialize_entry` | vendored-crates | foundation (`Response<T>::serialize` `0x1767c80`) |
| `0x2f1f3c0` | 347 | `<&T as Debug>::fmt` | rust-core | foundation (no direct caller found) |

The callers `0x22d16f0`, `0x22d7030`, `0x22d7a70` are evm-rpc `MethodResponse::response::<T>`-sized
functions; `0x1e24360`, `0x1e24a40`, `0x1e37200` and `0x29fee40` are in the evm-rpc parameter
deserializers. The three `HashMap::insert` windows each have one differing callee (`reserve_rehash` or
the value drop), so they are compiled matches with differing callees; the other eight have none.

## What the build shows (observation)

* Harness: `RE-011-i3922-jsonrpsee-server-glue` unchanged, plus `harness/build-units.sh N TARGET`, which
  sets `[profile.release.package.evm_rpc_probe] codegen-units = N` (18 in that packet). offline.log builds
  N = 1, 2, 16, 18 and 32 and gives all five object sets to the matcher, which keeps the best candidate
  per FDE. The setting that produced each window is in census.json (`object`).
* How they were found: a scratch scan of N = 1 to 32 with an owner rule for every crate, filtered against
  origin/main. Hits already on main were not registered again.

## Reproduce

    cd research/work-items/RE-011-i3922-server-glue-unit-sweep
    for n in 1 2 16 18 32; do bash harness/build-units.sh $n $TGT; cp -al $TGT/release/deps $OUT/cg$n; done
    python3 match.py --generate $OUT/cg1 $OUT/cg2 $OUT/cg16 $OUT/cg18 $OUT/cg32 --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-011-i3922-server-glue-unit-sweep

`match.py` is the `RE-011-i3922-forwarder-timeout-poll` matcher. All numbers are in [offline.log](offline.log).
