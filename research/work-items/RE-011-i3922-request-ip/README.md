# RE-011 · #3922 · Request IP lookup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice B, bx_f8vypmgd_agent-1. The [whole component study](../RE-011-node115-whole-evm-rpc-proof/README.md)
left the type of the 17-byte extension open. Can a standard Rust type
account for both halves of the key and the table probe?

## Evidence

- Change types: non-ui
- Proof of change: One previously unregistered .eh_frame FDE at ELF VA
  `0x2a06530..0x2a06707` (exclusive end). 443 of 471 bytes agree raw.
  All 28 differences fall inside seven compiler relocation fields.
- Runtime logs: [Offline tests and rebuild](offline.log) and [raw differences,
  bindings, caller VAs, constant and LSDA](records.json). Only the independent
  Rust harness ran. The target was read statically.
- Test results: IPv4 and IPv6 values succeed. Absent and empty tables,
  an unrelated key and a wrong dynamic value all release the snapshot.
  The tests check release counts and the four relevant sizes.

## Observations

Thirteen direct calls inside the slice land at this entry. The routine
calls 0x232ae70 before the table probe. It compares a 128-bit key, calls
through slots +40 and +24 and checks the dynamic type. Success places
17 bytes after a 120-byte value and copies 144 bytes including padding.
On failure 0x2a066bc writes 37 at +16 and the high bit of a zero word
at +0. The failure and cleanup paths both call 0x29e4c10.

The verifier checks both directions of the six symbol bindings. Only
unlinked PC32, PLT32 and GOTPCREL fields of width four and addend −4
are excluded. It checks the GOT relocations for the cleanup panic and
memcpy (dynamic symbol 7), the 16 bytes at 0x4557f0 and the 40-byte
exception table at 0x24e7d8. There is no jump table.

## Interpretation and limits

Rust 1.95.0 generates `TypeId(0xa65ad9692065030d37ae65ed6e200eef)`
for `std::net::IpAddr`. The probe uses `TypeId::of`, a u64 identity
hasher and a checked downcast. This reproduces the repeated 0x53 search
byte and both key comparisons without embedding the key or any linked
operands. Substituting `Option<Ipv6Addr>` preserves the 471-byte extent
but changes 15 bytes outside relocations and the search byte to 0x19.
Other controls corrupt an opcode, remove a relocation, split a binding,
change the constant and alter the exception table.

The independently authored MIT probe models the store, snapshot helper,
release, extension trait and error layout. Their field names, other
vtable entries, full helper bodies and external error meaning remain
unknown. This comparison covers only the lookup. It leaves the handler
bodies, component identity and whole ELF open. The verifier adapts
[permit selection](../RE-011-i3922-permit-selection/verify.py) at 717fd721ce.

## Connection to the store selectors

The block-receipts poll at 0x2a238e0 supplies a result buffer at
rsp+0x3a0 to the call at 0x2a2395a. On success it saves 16 bytes
from rsp+0x418 and one from rsp+0x428, exactly the payload at +120.
These moves trace the successful initial poll through two nested futures.

| Instructions | Source | Destination |
| --- | --- | --- |
| 0x2a23ad3..0x2a23aeb | rsp+0x418 | rsp+0x90 |
| 0x2a23b6e..0x2a23b85 | rsp+0x90 | rsp+0x498 |
| 0x2a23bac and 0x2a23bf8 | offset 0xf8 in a 0x109-byte copy via rsp+0x1258 | rbx+0x1e0 |
| 0x2a23c1d..0x2a23c33 | rbx+0x1e0 | rsp+0xb0 |
| 0x2a23cd7..0x2a23cee | rsp+0xb0 | rsp+0x460 |
| 0x2a23d1a and 0x2a23d56 | offset 0xc0 in a 0xd1-byte copy via rsp+0x2a0 | rbx+0x1c8 |

At 0x2a23d67 the child address is rbx+0xe8. The call at 0x2a23d76
enters the [selector](../RE-011-i3922-store-block-at/README.md), which
loads the byte at child+0xf0 and the preceding 16 bytes at child+0xe0.
These addresses agree with the final destination above.

`store_ip.py` substitutes IpAddr for the 17-byte stand-ins in temporary
copies of three Rust probes and reruns their target comparators. The
selector, both [projections](../RE-011-i3922-store-projections/README.md)
and [range poll](../RE-011-i3922-store-range/README.md) retain all
5,591 unlinked bytes. This establishes layout compatibility. The key
and downcast identify the type in the lookup itself. The block-receipts
poll remains unmatched and the cross-check earns no additional bytes.

## Replay

Run from the root with pyelftools 0.33 and cached Rust 1.95.0. The
release profile uses opt-level 3, ThinLTO, 16 codegen units, overflow
checks and save-temps.

```sh
p=research/work-items/RE-011-i3922-request-ip
CARGO_TARGET_DIR="$PWD/work/b/testbuild" cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml" -- --nocapture
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
python3 -B "$p/store_ip.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2a06530 --stop-address=0x2a06707 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2a238e0 --stop-address=0x2a23d7b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2a0bf50 --stop-address=0x2a0bfa5 artifacts/node/115/hl-node
readelf --dyn-syms -W artifacts/node/115/hl-node | grep ' memcpy@'
```
