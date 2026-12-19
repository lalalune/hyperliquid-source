# RE-011 #3918 | TransactionSigned MessagePack writers

Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 601644f413. Can one Rust build explain both writer types
reached from 0x529c420 and the different enum encodings inside them?

## Evidence

Full .eh_frame FDEs, ELF virtual addresses with exclusive ends.
Only the first two are first-party evm. The last two are generic
rmp-serde SerializeStruct methods instantiated on TransactionWire.

| Function | FDE | Raw equal | Outside RELA |
|---|---|---:|---:|
| TransactionSigned via FallibleWriter | 0x5b63fb0..0x5b640cb | 257/283 | 255/255 |
| TransactionSigned via Vec | 0x5b64380..0x5b644e3 | 333/355 | 331/331 |
| Transaction field via FallibleWriter | 0x5b6c070..0x5b6c285 | 445/533 | 445/445 |
| Transaction field via Vec | 0x5b69bb0..0x5b6a093 | 1163/1251 | 1163/1163 |

0x529c4db, 0x529c529 and 0x529c64d call 0x5b63fb0, while 0x529c67b
calls 0x5b64380. The first routine branches on writer+11, selecting
map or array length two, and calls 0x4f014f0 with the record at
+224. The other calls 0x4f012f0. Both then supply the transaction
at +0 to the outlined field writer with key length 11. Each field
writer advances the enum pointer by 16 and dispatches via a table
of signed offsets. The observed Vec envelope agrees with the
[earlier family-3 analysis](../evm-family3-typed-envelope-115/).
This comparison adds the compiled method, its caller and the
FallibleWriter counterparts.

| Variant | 0x93e28c table path ends at | 0x93e278 table path ends at |
|---|---|---|
| Legacy | 0x5b5ea70 | 0x5b5ecf0 |
| Eip2930 | 0x5b5faa0 | 0x5b5fd50 |
| Eip1559 | 0x5b5f410 | 0x5b5f6d0 |
| Eip4844 | 0x5b60150 | 0x5b60450 |
| Eip7702 | 0x5b60c30 | 0x5b60850 |

## Implementation and comparison

shape.patch extends the existing MIT block-writers harness with the
five variants used in the [JSON probe](../RE-011-evm-wire-json-5b61290/),
using the locked Alloy primitives. The payload pair supplies multiple
call sites for the same field type. The initial single-site build
inlined dispatch and measured 721 and 1,014 bytes. A separate module
exercising multiple allocation sizes keeps the Vec reserve helper
generic. Without it the Vec parent measured 322 bytes.

Two clean release builds reproduce the four rows together with
rustc 1.95.0, LLVM 22.1.2, ThinLTO, overflow checks, v0 names and
ten evm_ser codegen units. 2,198/2,422 raw bytes agree. All 2,194
bytes outside 57 four-byte PC32 and PLT32 fields agree, with addend
-4 and zero placeholders in bodies.bin. No raw-identical windows.
census.json preserves target bytes, every raw difference and destination,
helper sizes and hashes, CFI and all ten table labels. No LSDA.
Each target operand is decoded at an instruction boundary. The two
field calls resolve to the actual compared sections.

## Reproduce

From repository root on Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and cached locked crates.

```sh
M=research/work-items/RE-011-evm-rmp-signed-5b63fb0
W=$(mktemp -d work/mp-signed.XXXXXX)
(cd "$M" && sha256sum -c MANIFEST.sha256)
for x in a b renamed; do bash "$M/build.sh" "$W/mp-$x" "$x"; done
for x in a b; do
    python3 -B "$M/census.py" "$W" "$x" > "$W/$x.log"
    cmp "$M/offline.log" "$W/$x.log"
done
bash "$M/test.sh" "$W/mp-a"
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

For regeneration use --write, then python3 -B "$M/register.py" and
make catalogue. Changing transaction to transactioX leaves both
parent bodies unchanged but fails the data check. LegacX fails a
literal check on the reference path and changes the Vec immediate
at +144. All field omissions, unmasked byte flips and shifted,
short or long ranges fail. The two Rust tests cover record layout
and singleton-map framing only.

## Limits

The ten payloads and map, array and string helpers differ in extent.
The two Alloy signature writers and reserve match outside fields
as controls. No credit for their bodies, 0x529c420, synthetic probe
peers or the inherited conversion stand-ins. Original symbol layout,
indirect calls, transitive data and component denominator remain open.
No captured execution, signing or gate request. Next compare the two
Legacy payloads with a separate gasPrice wrapper.
