# RE-002 #11389 · Pretty JSON writer of SignedAuthorizationWire

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. No gate change. Component: evm (owner of the wire type, as for
the registered MessagePack writers `0x44f2580` and `0x5b64580` of RE-002-node115-evm-wire-encoders); allocated to vendored-crates part p18
by address only.

**Result.** 1 function, 731 bytes (635 raw-equal): the complete FDE `0x44f2b90..0x44f2e6b` equals, in every byte outside relocation
fields, the function rustc 1.95.0 emits for `<SignedAuthorizationWire as Serialize>::serialize` into
`serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>` when the unchanged harness of RE-002-node115-evm-wire-encoders is built with
**8 codegen units** (`build.sh OUT all 8`). Its only caller in the node is `0x46672e0` (pretty `serialize_entry` of the
`authorizationList` field, registered by RE-002-node115-json-map-entry-specializations-link). No other FDE of the node has this body.

## The one change

None to the source. That harness already writes every wire record with `serde_json::to_vec_pretty`, but its packet builds only with
16 units. At 16 units the same function is 687 bytes: the four calls of `RawVecInner::reserve::do_reserve_and_handle` lose their
`mov ecx, 1; mov r8d, 1` (element size and alignment), because that copy of the reserve function only has byte-vector callers in its unit
and the constants are folded into it. At 8 units the node shape comes back (the node calls the shared generic `0x43bd910`).
The 16-unit build is kept in `offline.log` as the control (no uncompared function matched). Other unit counts are not
recorded here.

## References

Of 26 references, 23 name the same thing in the node (the six key strings chainId, address, nonce, yParity, r, s; the pretty
`serialize_key` `0x4713ba0`; the ruint serializers `0x43c3a00` and `0x43c3b10`; the out-of-line entries `0x4662540` (yParity) and
`0x4665180` (r, s); `SerializeStruct::end` `0x44f4f10`; reserve `0x43bd910`; the panics). 2 are the serde_json panic locations, equal
in file, line and column but with another build path. 1 is open: the address writer `0x3d40320`, which the registry holds only as an exact
copy of the pretty JSON address writer `0x4e2dcf0`, so its symbol is not checked (`census.py` output in `offline.log`).

## Assumptions and gaps

- Type and field names are those of the harness, which takes them from RE-011-alt-evm-decoders; they are inferred, not independent.
- The unit count of the node is not known; 8 is the count that reproduces this function, not a claim about the whole node.
- Exception tables are not compared.

## Replay

```sh
p=research/work-items/RE-002-i11389-p18-evm-auth-pretty
python3 $p/census.py
bash $p/build.sh work/ea-8 all 8 && python3 $p/census.py --scan work/ea-8 all 8
python3 $p/census.py --select work/ea-8.pkl
```

`offline.log` holds the outputs; the builds were made under a scratch directory instead of `work/`. Nothing compiled here is run.
