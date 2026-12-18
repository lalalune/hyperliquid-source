# RE-001 #3906 · Proposal map readers

Foundation, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline bbb4b1cf3fe5464418265b3dedca060ee2412749.
Static analysis only. Can the shared SmallMap reader reproduce the three proposal paths
and distinguish the proposal key from a user address?

## Evidence

Only 0x27cb1b0 is registered here. The two sequences are positive controls
already registered by [p06](../RE-001-node115-p06-l1map-readers/README.md).
All three are map-reader entries in
[foundation ownership](../RE-001-node115-foundation-owner-evidence/functions.tsv).
Each range below is a complete half-open .eh_frame FDE with a corresponding
post-ThinLTO STT_FUNC of the same length. The dispatcher column gives the FDE
start and direct call instruction. The raw counts include relocation fields.

| Reader | Dispatcher / call | Range | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| Proposal MessagePack map | 0x1c00f20 / 0x1c01055 | 0x27cb1b0..0x27cb661 | 1126/1201 | 1125/1125 |
| Proposal MessagePack sequence | 0x1c00f20 / 0x1c01103 | 0x27fdf10..0x27fe330 | 989/1056 | 988/988 |
| Proposal JSON sequence | 0x2d6c060 / 0x2d6c151 | 0x2812a90..0x2812d9f | 725/783 | 723/723 |

At 0x27cb280 the map path sets length 8 and at 0x27cb28b passes
0x459370 (`L1TxHash`) to 0x17c73a0. The proposal builder 0x2da7120
compares two 16-byte loads per key at 0x2da7169..0x2da719f with
stride 0xa0. Both MessagePack paths reach 0x1ad6690, the sequence
through 0x1a302f0. JSON reaches 0x1f3b910 through 0x1dd3ea0.
The field runs at 0x5c9ff5 and 0x5d36b0 include `struct Proposal with
7 elements`. Cleanup at 0x2783b40 accesses capacities at +32 and +56
and a nested map at +80. Together these support a 32-byte hash key
and 128-byte Proposal value. The earlier CStaking model in
[alt_state_decode](../RE-008-alt-vault-oracle-meta/harness/l/src/lib.rs)
uses a User key for proposals. That pair fails the 160-byte size assertion.

The sequence count cap at 0x27fdf2a is 0x1999, floor(1 MiB / 160).
The MessagePack readers reference the duplicate-key error and converge
on the same builder and row cleanup. Three Aqav2 readers from the initial
probe are excluded because main registered them independently.

## Implementation and comparison

[src/lib.rs](src/lib.rs) instantiates the existing
[SmallMap visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs).
A preliminary bare Hash32 probe produced a 1,853-byte MessagePack map
visitor. The L1TxHash newtype gives the required 1,201 bytes and the same
two sequence lengths. The verifier resolves the newtype string in a second
codegen unit and checks it against the target. No bare hash result is counted.

Both clean builds gave the same [body pool](bodies.bin) and
[census](census.json). The registered map has 1,126/1,201 bytes equal
raw and 1,125/1,125 equal outside 19 four-byte PC32, PLT32 or
GOTPCREL fields with addend -4. [compare.py](compare.py) pins each
destination including growth slots, row readers, cleanup and error paths.
It checks the memcpy GLOB_DAT slot 0x64df508, unwind stub 0x63f0a50
and JUMP_SLOT 0x64ee178. All 188 LSDA bytes and the FDE instruction
streams agree allowing 4 trailing DW_CFA_nop bytes in the object
for 0x27fdf10 only. An opcode flip fails comparison.
A changed memcpy displacement passes the byte mask and fails the binding
check. Size mismatches fail before qualification.

## Reproduce

From the repository root on Linux x86-64 with binutils and the locked offline
dependencies. See [offline.log](offline.log) for versions and results.
Cargo.toml selects opt-level 3, 16 codegen units, overflow checks and ThinLTO.
The script builds but never runs the probe or capture.

```sh
p=research/work-items/RE-001-node115-proposal-map-27fdf10
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
for a in 27cb280 2da7169 2783b40; do
  objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+368)) artifacts/node/115/hl-node
done
```

To regenerate, run `python3 "$p/compare.py" "$deps" --write` with a
check.sh release/deps directory. Use the census command with --register
in place of --verify, then make catalogue and python3 tools/byte_window_overlaps.py.

No gate change. Callee identity, full wire schemas, dynamic resolution,
CIE/personality, vtables and whole-component equivalence remain open.
Next verify 0x17c73a0 and the proposal key decoder independently.
