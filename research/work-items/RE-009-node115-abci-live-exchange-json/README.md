# RE-009 #3923 — Does the live pretty state writer match an exchange wrapper?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI first-party window `[0x22ebc70,0x22ebdbd)` only. This follows the
pretty path in RE-009-node115-abci-serializer-identity and the independent
behavioral checks in RE-009-json-pretty-writers-115.

## Reproduce

From repository root with locked Cargo dependencies cached, run

```sh
d=research/work-items/RE-009-node115-abci-live-exchange-json
bash "$d/run.sh" > work/exchange-replay.log
diff -u "$d/offline.log" work/exchange-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

`run.sh` builds the existing locked probe offline, then `verify.py` invokes
rustc 1.95.0 twice in separate temporary directories and compiles two
negative variants. All options are in the scripts. No target or probe
binary runs. Initial capture used `bash "$d/run.sh" --write > "$d/offline.log"`
and one `bash "$d/register.sh"` on the unregistered tree, followed by
`make catalogue`. Only rustc symbol hash labels in replayed JSON may be
renumbered by first occurrence. Raw bodies and local two-build equality
have no such allowance.

## Evidence

The indexed FDE at 0xcfa814 has range 333. The call at 0x26a2e7b inside
0x26a2c80 reaches its start. The writer references eight bytes at 0x458fc8
(`exchange`), calls 0x26077c0, 0x2c6c800 and 0x232b070 in order, and
has two reserve edges to 0x231e050. The panic paths bind the 40-byte
unreachable message at 0x5f2167, ser.rs locations 664:42 and 2022:9,
and slots 0x64df730 and 0x64df520 to 0x1680e60 and 0x1681da0.
The comparison uses filename basename, line and column, excluding build
directory prefixes. The FDE and the emitted STT_FUNC agree on range and
unwind program. There is no LSDA or personality here.

## Implementation and comparison

Reuse the independent ExchangeOnly derive and opaque Far serializer from
RE-009-i3923-abci-json-field-writers-115. The new adapter delegates to
serde_json's PrettyFormatter with an out-of-line end_object. This is a
model of the call boundary, without a claim about original source types.
`bodies.bin` holds unplaced objects' function bytes, positive first.
`census.json` includes input hashes, offsets, raw comparison, destinations,
unwind data and same-length candidates. Only eleven four-byte object RELA
fields (PC32, PLT32 or GOTPCREL, addend -4) are excluded. Each must coincide
with a decoded operand and bind the expected address. Placing the observed
destinations gives 333/333 bytes. This placement is conditional on the
target addresses.

## Results and limitations

294/333 raw, 289/289 outside RELA, unique among 119 equal-length FDEs.
Flipping the first opcode fails comparison. Perturbing each operand passes
the masked test and changes the decoded destination. Renaming the field to
`exchAnge` passes the instruction comparison but fails the literal check.
Omitting the adapter gives 613 bytes, the shape of the separate 0x5481690
probe. The 142-byte reserve also agrees outside its three operands and is
already registered. The emitted key and close helpers are 1046 and 320
bytes versus 520 and 311. Independent registrations for 0x26077c0 and
0x232b070 cover those bodies separately. The 175-byte placeholder does
not reconstruct the 2675-byte value serializer at 0x2c6c800. Panic helper
bodies, deeper data, full linking and component identity remain open.
