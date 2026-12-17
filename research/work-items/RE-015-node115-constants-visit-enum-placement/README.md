# RE-015 · #3909 · Operand destinations of the `AwsName` MessagePack `visit_enum` (`0x14be160`)

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Window**: `0x14be160..0x14be627`, one complete FDE, 1,223 B
- **Static only**: the node is read, never executed

## Result

The [RE-001 packet](../RE-001-node115-serde-w3-residual-visitors/README.md) compiled this body with
rustc 1.95.0 and registered it with two masked fields. Both destinations are now chosen without reading
those fields. Writing them into the body gives the node bytes: 1,215 equal before, 1,223 after.

| Field | Destination | Why |
| --- | --- | --- |
| jump table, `+43` | `0x463f48` | the only aligned `.rodata` position whose 79 cells equal the compiler's entries |
| call, `+17` | `0x14b3080` | the only equal copy of `rmp_serde` `any_inner` that the other 79-way `visit_enum` calls |

The node holds 175 copies of the 1,769-byte `any_inner` that are equal outside relocated fields, so its
bytes do not select one. `0x14be630` does. It is a separate 2,800-byte function that makes exactly 79
calls to one destination (`unit_variant` at `0x14ceae0`), and it calls `0x14b3080`. No other caller of any
copy has that shape. The window itself is excluded from the caller search.

## Credit

None. The callee is decoded from another node function and the table address from node `.rodata`. Raw-equal
credit needs bytes that a build or a real link produced, so the registry keeps the masked compiler body of
the RE-001 packet. This packet only identifies both destinations.

## Controls

All 174 other copies fail the raw comparison, as do both fields shifted by eight bytes. The test also
corrupts a table entry and the compiled body.

## Limits

The choice assumes both functions are `visit_enum` of the same enum with the same reader type. The raw
equality of the linked body agrees with it. `0x14be630` is matched separately in
[RE-015-node115-aws-name-visit-enum](../RE-015-node115-aws-name-visit-enum/README.md). No new extent is
added, and the constants identity gate stays false.

## Reproduce

```sh
p=research/work-items/RE-015-node115-constants-visit-enum-placement
python3 $p/verify.py
python3 -m unittest tests.test_constants_visit_enum_placement_115 -v
(cd $p && sha256sum -c MANIFEST.sha256)
```
