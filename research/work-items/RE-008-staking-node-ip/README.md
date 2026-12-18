# RE-008 #3928 · Can the pretty NodeIp writer retain the outer indentation?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Base `e10c6b58c6` plus the staking
lane's [disabled IP packet](../RE-008-staking-disabled-ip/README.md)
and its comparison readers. Only the 806-byte parent is proposed here.

## Evidence

The call at 0x2c7a31a in CStaking leads through 0x2ce51d0 (17 bytes
of field name at 0x60ccc1, `disabled_node_ips`) and 0x25b51c0 to the
call at 0x25b5421. It targets [0x26a7330, 0x26a7656), FDE 0xd404b0.
The [offline log](offline.log) includes transfer bytes. The writer
loads depth into r13 at 0x26a733e and checks for addition overflow.
It selects `Ip` at 0x5f3ede, emits colon and space at 0x26a746d,
calls 0x25bd500 at 0x26a7483, checks rax for error, then restores
r13 at 0x26a7496 on success. The overflow path at 0x26a7649 selects
a Location at 0x64377c0 and calls through 0x64df520.

## Implementation and comparison

The earlier [probe](../RE-008-staking-disabled-ip/build.sh) uses
`Ip(std::net::Ipv4Addr)`. Its pretty writer reloads depth and has
850 bytes. Here [build.sh](build.sh) generates a one-field Rust wrapper
in the writer's module. It adapts the licensed serde_core 1.0.229
IPv4 Serialize implementation and digit formatter from the pinned
vendor file (MIT or Apache-2.0). The only unsafe operation permitted
in the generated wrapper is the upstream ASCII to UTF-8 conversion.
No vendor file changes. The wrapper gives the optimizer visibility
of the scalar writer. This placement is experimental. No inference
of an original wrapper type or original compilation units is required.

Both builds give [identical raw code](bodies.bin), 742/806 raw equal,
742/742 outside the 16 four-byte compiler relocations. The
[census](census.json) includes every field, destination and symbol.
S+A-P with A=-4 accounts for two PC32 data references, eleven PLT32
calls and three GOTPCREL fields. Full comparison gives 806/806.
The Location matches by source suffix, line 2022 and column 9. The
paths and lengths differ. Both memcpy loads use the GLOB_DAT slot
0x64df508. There is no observed vtable dispatch here.

Following the same build's payload symbol yields 358/382 raw,
350/350 outside fields and 382/382 placed at 0x25bd500. The parent
and payload reference the same escape writer and reserve routine.
These and the decimal formatter reproduce the earlier packet's raw
body hashes. The overflow slot points to 0x1681da0, with 17/25
raw and 17/17 outside fields. The six CIEs and CFI streams agree
with their targets, with no LSDA. Only parent and payload undergo
full placement here. The remaining four bodies are helper checks.

Each single-byte corruption of the two placed functions fails the
full test. The masked check misses precisely the relocation bytes.
All six one-byte truncations fail. The sibling copies at 0x422fb10
and 0x5a2fb10 pass the masked parent check but use different payload
destinations at +340, so neither passes this placement.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
The trading-state harness and lockfile are from
`1a3e8927f730fedbf665a865d68d041d5cdce9a8`. The release profile
uses ThinLTO, overflow checks and eight library codegen units.
Use fresh directories. No compiled program or captured binary runs.

```sh
p=research/work-items/RE-008-staking-node-ip
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/node-ip-a
bash "$p/build.sh" work/node-ip-b
python3 -B "$p/check.py" work/node-ip-a work/node-ip-b > work/node-ip.log
cmp "$p/offline.log" work/node-ip.log
```

## Results and limitations

One relocation-qualified staking FDE. No additional credit for twins
or dependencies. The comparison assumes captured placement, leaving
link order, path strings, outgoing helper references, dynamic memcpy
and the full staking denominator open. No gate change. Next compare
the indented jailed_signers collection at 0x25bcc00 with its iterator
compiled in the same unit.
