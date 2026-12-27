# RE-008 / #3912: which source gives the MessagePack `OidOrCloid` content reader at `0x421af50`?

- Component ID: `action-wire`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (body, relocation fields, literals, callee bodies); inference (Rust names, the build device)
- Scope: one function. No progress gate is requested.

## Result

`0x421af50..0x421b142` (498 bytes, whole FDE) equals the body that rustc 1.95.0 builds for
`<OidOrCloid as Deserialize>::deserialize::<ContentDeserializer<rmp_serde::decode::Error>>` outside its 13 relocation fields
(52 bytes); 450 bytes are raw-equal.

| What | Value |
| --- | --- |
| Source | `probe/src/lib.rs`: `#[serde(untagged)] enum OidOrCloid { Oid(Oid), Cloid(Cloid) }`, `Oid(u64)`, `Cloid(H128)`, all derived |
| Build | cargo release, ThinLTO, 16 codegen units, serde 1.0.229, rmp-serde 1.3.0, both unpatched |
| Enum name | read from the node: the 58-byte literal at `0x7c93c2` is `data did not match any variant of untagged enum OidOrCloid` |
| Newtype name | the 5-byte literal at `0x7c93bd` is `Cloid` |
| Callers (direct `call`) | `0x39bee00` twice, `0x3a63240` twice; both are registered MessagePack `deserialize_struct` content readers (`fam-a-order-39bee00`, `fam-a-order-3a63240`) |

The node holds three copies of the enum's error message (`0x5f4220`, `0x7c93c2`, `0x924f25`). Five functions point at them:

| Message copy | Function | State before this packet |
| --- | --- | --- |
| `0x5f4220` | `0x269f230`, `0x269f3b0` | registered (`node115-alt-action-deserialize-269f230`, `node115-aw-oid-global-set-269f3b0`, the JSON reader) |
| `0x7c93c2` | `0x421ad40`, `0x421af50` | both uncovered; this packet matches `0x421af50` |
| `0x924f25` | `0x5380140` | registered (`node115-alt-action-deserialize-5380140`) |

The function reads the buffered content twice: first as `Oid`, then as `Cloid`, and returns the custom error when neither fits.

The packet's objects carry legacy symbol names, which do not show the generic argument. That the body is the instance for
`ContentDeserializer<rmp_serde::decode::Error>` rests on its error constructor (`0x30466c0`, `rmp_serde::decode::Error::custom`, equal
body) and on its two callers.

## Called functions

`verify.py --write` and `--rebuild` compare every function the probe body calls with the node function its call field reaches
(`records.json`, `callee_body`); the plain replay reads the stored result.

| Field | Node address | Bytes | Probe function | Body |
| ---: | --- | ---: | --- | --- |
| +57 | `0x3b2ce60` | 290 | `Oid` visitor `visit_newtype_struct` | equal outside relocation fields |
| +170, +480 | `0x4233370` | 445 | drop of serde `Content` | equal outside relocation fields |
| +233, +420 | `0x4232440` | 209 | drop of `std::io::Error`, pointer argument | equal outside relocation fields |
| +263 | `0x3b2a5f0` | 232 | `ContentRefDeserializer::deserialize_newtype_struct` | equal outside relocation fields |
| +442 | `0x30466c0` | 122 | `rmp_serde::decode::Error::custom` | equal outside relocation fields |
| +494 | slot `0x64df4c0` | 20 | `core::panicking::panic_in_cleanup` | equal outside relocation fields |
| +221, +408 | slot `0x64df4a0` | 165 | `_rjem_je_sdallocx` | differs: the probe links a 6-byte stand-in allocator (`probe/src/jem_abi.rs`) |
| +488 | `0x63f0a50` | | `_Unwind_Resume` | address only |

## The build device

The node passes the address of the `io::Error` to its drop (`0x4232440`, 209 bytes). In a plain build LLVM rewrites that drop to take
the error by value, and the reader comes out at 371 bytes. `io_error_users` in `probe/src/lib.rs` shows the drop's address
once, which keeps the pointer argument. This is a device of the probe. It says nothing about what in the node's source keeps the pointer;
`0x4232440` has 26 direct call or jump sites in the node, two of them in this function.

## Reproduce

From the repository root, rustc and cargo 1.95.0, no target code executed:

```
python3 -B research/work-items/RE-008-i3912-oid-or-cloid-rmp-421af50-115/verify.py            # replay the stored body
python3 -B research/work-items/RE-008-i3912-oid-or-cloid-rmp-421af50-115/verify.py --rebuild  # two builds, about one minute
```

`offline.log` is the standard output of the second command.

## Checks

- Positive: equal length, equal bytes outside the relocation fields, FDE extent, both literals equal to the node's bytes, every
  call field decoded from the node.
- Rebuild: a fresh build reproduces `bodies.bin`, the relocation list and the callee comparison.
- Corruption: each of the 446 single-byte changes outside the relocation fields is rejected.
- Control `--cfg no_device` (the device removed): the readers of the enum have 70, 88, 371 and 522 bytes; none qualifies.

## Other unit counts (scratch runs, not part of `verify.py`)

The packet's probe, built through `verify.py`'s `build` with `CARGO_PROFILE_RELEASE_CODEGEN_UNITS` set in the environment:

| Codegen units | Readers of the enum (bytes) | Equal to `0x421af50` |
| --- | --- | --- |
| 1, 2 | none as a separate function (inlined into the callers) | no |
| 3, 4 | 502 (MessagePack), 525 (JSON) | no |
| 5, 6, 8, 16, 32, 64, 256 | 498 (MessagePack), 525 (JSON) | yes |

So this function fixes the unit count only as "five or more". The patched harness of `RE-008-i3912-oid-global-set-readers` (the full
payload model) with the same device also gives the equal body at 16 units when the device stands in the enum's module, and 371 bytes at
3 and 16 units when it stands in another module.

## Gaps

- **The JSON reader next to it, `0x421ad40` (527 bytes), is not matched and not registered.** Every build above that keeps it a
  separate function gives 525 bytes.
  The built body differs from the node in one test: the node has `cmp rax, 1; jne` after the call of the `Oid` visitor, the build has
  `test al, 1; je`. The callee is the same (the built 197-byte visitor equals `0x3b2cd90`). The reader's pre-link code already holds the
  one-bit test, so unit counts (3 to 256), the place of the enum and a crate reduced to these types do not change it. An incremental
  build of the full payload model does produce the node's `cmp` but changes the rest of the body (514 bytes).
- Unwind tables and the LSDA are not compared.
- The module and crate of the enum are not recovered. The probe is one crate with one module.
- `Cloid`'s inner type is the 16-byte hex reader of the `RE-008-fam-a-order-decoders` wires harness, copied into the probe. Its reader
  is behind `0x3b2a5f0`, whose body is equal, but the inner type's name is not read from the node.
- The probe pins serde_json 1.0.152 (as that harness does); the node's JSON error constructor is labelled 1.0.154 in the catalogue.
  The MessagePack reader does not call serde_json. The JSON attempt above was not repeated with 1.0.154.
- The allocator is a stand-in; only the slot the call goes through is bound.
