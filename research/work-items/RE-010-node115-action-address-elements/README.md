# RE-010 · Address elements in the inner multisig tuple

The [inner writer](../RE-010-node115-action-inner-writer/README.md) left
two 405-byte candidates for 357-byte callees. This comparison uses Linux
x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
on source base `73981d0fd632e4df8665a80519ad740150537819`.

## Call sites and code generation

The 1,300-byte signer at 0x421bb70 calls the 702-byte writer at 0x41d4870.
The writer passes the start of the tuple at 0x41d48fd and its second
20-byte address at 0x41d4919. The displacements select distinct complete
FDEs. Neither element has an exception table.

| Tuple role | Target interval, end exclusive | Raw equal | Outside relocation fields | Rebound |
| --- | --- | ---: | ---: | ---: |
| Multisig user | 0x41d3a50..0x41d3bb5 | 337/357 | 337/337 | 357/357 |
| Outer signer | 0x41d1a60..0x41d1bc5 | 337/357 | 337/337 | 357/357 |

The [previous bare H160 comparison](../RE-010-node115-action-inner-writer/helpers.json)
has two calls to the hex formatter per element. With a buffered tuple,
rmp-serde 1.3.0 tries its OnlyBytes serializer first. A derived Serde
newtype lets that serializer reject the wrapper before formatting its
contents. The regular serializer delegates to H160. This leaves one
conversion after the buffer branch, as observed at offset 0xf8. Rust
`repr(transparent)` controls storage here. The Serde derive still emits a
newtype. The result is consistent with this representation and does not
identify the original Rust type or its name.

[build.sh](build.sh) changes only the two element types and their construction
in the prior harness. One rustc STT_FUNC for the rmp-serde tuple method
accounts for both calls in the rebuild. The two target bodies have their
own displacements. [check_elements.py](check_elements.py) checks the parent
bytes and exception tables, follows both calls and separately places each
child's five four-byte fields, all with addend −4. The PLT32 calls go to
array length 0x3d50270, integer 0x3d517e0 and string 0x41c6110. GOTPCREL
slots 0x64df4a0 and 0x64e4d08 resolve to deallocation at 0x635de30 and hex
formatting at 0x2eabb50. The two intervals count only as dependency code.

## Evidence

Change types: non-ui

Test results: Two independent ThinLTO links yielded identical records and
replayed all 98 signer triples, including 153 recovered addresses and 141
expected errors. Both parent comparisons and the six earlier tuple cases
passed. The verifier rejected a bit flip at every position outside the
relocation fields and a one-byte shift of each destination.

Proof of change: [records.json](records.json) and [rebuilt.hex](rebuilt.hex)
retain the full target and object bytes, masks, call operands, raw
differences and 14 additional instruction-model cases. For each role,
zero, all-ff and increasing input bytes give a 42-character lowercase
hex string with prefix. A synthetic two-byte buffer flushes the array
length and integers 127 and 128 as `93 7f cc 80` before the address. A
length error leaves no bytes and a first integer error leaves `93`.
Neither releases the buffer. A string error follows buffer release and
preserves the four-byte prefix. All three errors return the injected pair
under the high-bit tag. These cases force internal state and substitute
callee errors. They establish no reachability claim for the named writer.

Runtime logs: [validation.txt](validation.txt) records offline checks on
Linux x86-64. Only the independent Rust harness was executed. The node
image was read as data. With the previous packet's offline inputs and
Rust 1.95.0, run from the repository root.

```sh
p=research/work-items/RE-010-node115-action-signer-entry
w=research/work-items/RE-010-node115-action-inner-writer
d=research/work-items/RE-010-node115-action-address-elements
bash "$p/build.sh"
bash "$w/build.sh"
bash "$d/build.sh"
python3 -B "$d/check_elements.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The same build reproduces five unequal writer helper comparisons for
array length, the two action serializers, integer encoding and tuple end.
The element's string helper is 1,307 versus 1,270 bytes. The previously
registered hex helper agrees outside 15 relocation fields, whose linked
data and destinations are outside this comparison. No parent, helper or
first-party match is added for these. Whole-component identity remains open.
