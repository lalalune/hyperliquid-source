# RE-008 #3928 · Which IPv4 payload does disabled_node_ips call?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence with the staking comparison readers added to
base `1885f30f46`. The SHA-256 of RE-008-staking-json-state/census.py is
`7209a7d5381a9b89975985a228d0859fff3708d89ad318a46ac5950bf064c2bf`.
Harness and lockfile from
`1a3e8927f730fedbf665a865d68d041d5cdce9a8`, vendored serde_core 1.0.229
and serde_json 1.0.154. All addresses are linked VAs, ends exclusive.

## Evidence

The CStaking writer calls 0x2ce51d0 at 0x2c7a31a. At 0x2ce51d8 that
field writer selects 17 bytes at 0x60ccc1 (`disabled_node_ips`) and jumps
to 0x25b51c0. Its call at 0x25b5421 reaches 0x26a7330. This parent
selects `Ip` at 0x5f3ede, writes colon and space at 0x26a746d, then calls
0x25bd500 at 0x26a7483. See [offline.log](offline.log) for the transfer
bytes and [comparison.json](comparison.json) for complete FDE ranges,
object symbols, masks, destinations, CFI and digests. No indirect
dispatch via a vtable was seen in the seven compared functions.

[Wave 3](../RE-012-i3927-node-runtime-relocations-wave3/comparison.json)
placed six call fields of node115-fde-deptwin-25bd500 for 374/382 bytes
using proximity and address bands. The two outstanding PC32 fields at
+83 and +112 both select 0x5f1383. The object and target each contain
all 200 bytes of the concatenated decimal pairs 00 through 99 there.
The direct calls resolve to the same helpers as wave 3. Following the
compiled symbols now tests those bodies too. The three calls to
0x25be0d0 format the remaining octets after the inlined first one.
Both digit lookups in that helper also select 0x5f1383.

## Implementation and comparison

[roots.rs](roots.rs) instantiates the existing type library with pretty
JSON, compact JSON and named MessagePack callers. The two JSON NodeIp
functions refer to `Ip` and write distinct delimiters (0x203a versus
0x3a). Their compiler relocations at +342 and +145 select different
IPv4 symbols with identical object bytes. Their escape writers also
have distinct symbols and identical object bytes. The staking path and
delimiter support the pretty interpretation. The 382 bytes alone leave
the format ambiguous. The verifier follows the pretty symbol chain.

| FDE start | Inferred role | Raw equal / bytes | Fields |
|---|---|---:|---:|
| 0x25bd500 | Ipv4Addr::serialize | 358 / 382 | 8 |
| 0x25be0d0 | format_u8 | 234 / 290 | 14 |
| 0x25bf330 | format_escaped_str_contents | 512 / 552 | 10 |
| 0x231e050 | do_reserve_and_handle | 130 / 142 | 3 |
| 0x231dc90 | finish_grow | 217 / 233 | 4 |
| 0x1680cbf | panic_bounds_check | 49 / 61 | 3 |
| 0x141e264 | RawVec handle_error | 13 / 21 | 2 |

Both builds gave [the same raw STT_FUNC bytes](bodies.bin), 1513/1681
raw equal and 1505/1505 outside relocation fields. All seven required
relocation. The verifier uses the target layout with an explicit symbol
and data mapping. It computes S+A-P for 11 PC32, 11 PLT32 and 22
GOTPCREL fields, each four bytes with addend -4. All 1681 bytes then
agree. It compares the full 256-byte escape and 16-byte hex tables, the
55-byte bounds message, each FDE's 24-byte zR CIE and 221 total CFI bytes.
No LSDA. Six panic locations match by source suffix, line and column.
Their build paths and lengths differ. The memcpy slot has a GLOB_DAT
relocation. The relative slots are checked against the captured ELF.

The adjacent twin at 0x25bd380 passes the masked test but fails placement
at 0x25bd500. Every body truncated by one byte fails. A one-bit flip in
each byte of each placed body escapes masking exactly inside a relocation
and always fails full comparison.

## Reproduce

Run from the repository root with Linux x86-64, rustc 1.95.0
(59807616e), Python 3.12, pyelftools 0.33 and Capstone 5.0.7.
Use fresh directories. The checked release profile uses ThinLTO,
eight library codegen units and saved post-LTO objects. No binary runs.

```sh
p=research/work-items/RE-008-staking-disabled-ip
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/ip-a
bash "$p/build.sh" work/ip-b
python3 -B "$p/verify.py" work/ip-a work/ip-b > work/ip.log
cmp "$p/offline.log" work/ip.log
```

## Results and limitations

These are dependency checks with no new registration or gate credit.
Placement uses observed addresses and does not recover linker ordering.
Allocator names on four outgoing slots are inferred from the object.
Their implementations, the outgoing panic and formatting routines,
runtime memcpy, complete data and whole-component extent remain open.
No credit for other copies, the 1182-byte entry or the 806-byte parent.
The pretty parent still compiles to 850 bytes. It reloads the depth at
+0x167, whereas 0x26a733e saves it in r13 and 0x26a7496 restores it
after the call. Next test whether cross-unit propagation of the IPv4
serializer's memory effects eliminates that reload.
