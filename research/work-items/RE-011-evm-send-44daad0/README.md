# RE-011 #3918 | Pretty SendToEvmData at 0x44daad0

Component evm, Linux x86-64 node #115. Input artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 485a9c7ab9 with the chain writer at 0x44caa00 in the same lane.
Static comparison of one complete writer. No gate change.

## Evidence

The unique FDE at 0xec2700 covers ELF VAs [0x44daad0, 0x44dad77).
In [0x4658b00, 0x4658be4) the optional field's present path calls the
writer at 0x4658b4a. See RE-011-evm-chain-json-44caa00 for the separate
chain entry. The five string lengths and addresses are checked against
the object and the target. The ordering below follows the writer's calls.

| Key and VA | Input offset | Value or entry call | Target |
|---|---:|---:|---:|
| destination_recipient 0x7d0668 | 32 | 0x44dab74 | 0x3d3f8d0 |
| destination_chain_id 0x7d067d | 80 | 0x44dabda | 0x44caa00 |
| gas_limit 0x7d0691 | 64 | 0x44dabf7 | 0x4648c20 |
| nonce 0x7d0578 | 72 | 0x44dac62 | 0x43cdf40 |
| data 0x45a158 | 0 | 0x44dac7e | 0x4656d90 |

0x44dac05 checks the compound tag after the gas entry. The nonzero path
builds error code 10 and calls through 0x64e0b08 to 0x5c54800.
The zero path emits the nonce key, reserves two bytes if needed,
stores colon and space, loads the writer and then loads the u64.
The flag store at 0x44dac67 follows the decimal call directly.
0x44dac8b closes the struct. The three indirect calls resolve to the error
constructor, unreachable panic and overflow panic. The two serde_json
Locations reference ser.rs at 664:42 and 2022:9. The struct close
references a third Location at 2032:9. The comparison checks
both nested file pointers and the 40-byte unreachable message.

## Implementation and comparison

send.rs specializes the five-field writer for PrettyFormatter on a
borrowed Vec. It uses the MIT layout model in
RE-011-evm-pretty-transfer-5af7500/send.rs and the Chain serializer
from RE-011-evm-chain-json-44caa00. The field names are observed.
Rust declarations, offset-zero data ownership, the niche model and
compiler partitioning are hypotheses. Gas and data use separate
non-inlined SerializeStruct field functions with variable keys. Retaining
these as function pointers prevents constant propagation of the keys.
Without that retention the writer was 643 bytes. The synthetic values
in main only retain specializations.

The stock derived probe gave a 684-byte candidate in a four-unit build
with a separate Nonce serializer. Keeping the fallible u64 result in
the specialized probe also gave 684 bytes including a result check.
A Cell load gave 679 bytes but reversed the writer and nonce loads
at offsets 395, 397 and 399 through 401. The accepted probe outlines
the integer conversion in a temporary serde_json 1.0.154 build copy
and assumes successful writes into Vec. profile.py preserves Location
line numbers and adapts the borrowed writer bound from the MIT
RE-005-i3912-pretty-force-epoch profile. This specialization is
unsuitable for fallible writers or arbitrary formatters. The parent
Cargo.lock supplies serde 1.0.229 and itoa 1.0.11. No workspace claim.

Two independent builds produce the same complete 679-byte STT_FUNC
and census. One relocation-qualified match, zero raw-equal bodies.
592/679 bytes agree raw. All 583 bytes outside 24 four-byte RELA
fields agree. The fields are 13 PLT32, eight PC32 and three GOTPCREL
with addend -4. Each destination is decoded at an instruction boundary.
bodies.bin is unchanged object text. census.json records target bytes,
unequal offsets, symbol bindings, locations, caller, CIE and FDE.
The 24-byte CIE and 43 CFI bytes agree, excluding FDE linkage and PC.
There is no LSDA on this body.

An earlier standalone specialization matched the writer, but the
228-byte optional caller in that build resolved to a different derived
753-byte serializer. The generic Serialize implementation here closes
that gap. At 0x4658b3e the caller checks the first word against zero.
The zero branch at 0x4658b5a writes null. The other branch's PLT32
at offset 75 refers to the same symbol and body as the 679-byte
writer. The comparator resolves all seven caller fields, checks the
shared key and reserve symbols and verifies the caller CIE and CFI.
The caller agrees on 201/228 raw and 200/200 unmasked bytes. It
remains credited solely to action-wire in RE-010-alt-action-serializers.

Four previously registered helpers match outside their fields in this
same build. Their records include CFI and decoded destinations. Both
integer writers use the same decimal pairs, memcpy import and reserve.
None receives additional credit.

| Helper | Object / target | Equal outside fields |
|---|---:|---:|
| Chain 0x44caa00 | 427 / 427 | 391 |
| nonce 0x43cdf40 | 434 / 434 | 398 |
| struct close 0x44f4f10 | 330 / 330 | 306 |
| reserve 0x43bd910 | 142 / 142 | 130 |

Four direct helpers differ in extent. Key 0x4713ba0 measures 377/520,
recipient 0x3d3f8d0 250/324, gas 0x4648c20 273/258 and data
0x4656d90 264/147. The earlier standalone build matched the data
entry via SerializeMap but missed the struct close at 355/330.
Reserve calls a 382/233 growth helper. Transitive code and data,
runtime bindings, final link placement and the EVM denominator
remain open. In particular the gas entry at 0x4648c70 calls
0x46ef580 before the memcpy at 0x4648c99. The separate registrations
for these functions do not establish their equivalence in this build.

## Reproduce

From repository root on Linux x86-64 with cached locked crates, rustc
1.95.0 (59807616e, LLVM 22.1.2), Python 3.12, Capstone 5 and pyelftools.
build.sh records exact flags including four codegen units, ThinLTO and
overflow checks. Only the independent Rust tests run. The comparison
uses the post-ThinLTO relocatable objects. The build remaps the probe
directory to evm_send. Moving the unremapped source left the body
unchanged but changed LLVM symbol suffixes and a string pool addend.
Two clean builds in different source directories now agree on the full
report without removing any symbol suffixes.

```sh
p=research/work-items/RE-011-evm-send-44daad0
out=$(mktemp -d work/sender.XXXXXX)
for n in a b; do
    bash "$p/build.sh" "$out/$n"
    python3 -B "$p/census.py" "$out/$n" >"$out/$n.log"
    cmp "$p/offline.log" "$out/$n.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x44daad0 --stop-address=0x44dad77 artifacts/node/115/hl-node
```

The initial census uses --write. Register with python3 -B "$p/register.py"
and run make catalogue after staging the packet. Tests exercise all initial
capacity requests from zero through the output length for four records,
including 9999/10000, integer maxima and empty/nonempty byte strings.
A separate test checks both None and Some in a nested entry.
The comparator rejects an omitted mask, shortened, extended and shifted
bodies, and a bit flip at every offset by either text or destination.
A rebuilt gas_limiX key gives identical text and fails the literal check.
