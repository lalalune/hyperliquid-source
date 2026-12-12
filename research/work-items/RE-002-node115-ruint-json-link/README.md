# RE-002 · ruint JSON deserializers

Four complete FDEs match all 3,608 bytes in Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Their [wave 4 records](../RE-002-node115-thinlto-wave4-census/census.json) matched 3,275 bytes before placement. The [raw code](linked-code.bin) therefore recovers 333 bytes. Two [switch tables](linked-tables.bin) add 264 independently checked data bytes, excluded from code totals. The [report](linked-comparison.json) binds each field to the original source and target hashes. No comparison masks are applied after linking.

| Caller starts | Bytes each | Outside cleanup peers | Switch table |
| --- | ---: | --- | --- |
| `29ff420` | 1,539 | `29fee40`, `29ffb40` | `601088` |
| `43c5390` | 1,539 | `43c4800`, `43c4dd0` | `7c9eec` |
| `29ffa30`, `43c46f0` | 265 | none | none |

## Placement checks

The [matrix build](../RE-002-node115-ruint-msgpack-link/README.md) with Rust 1.95.0, ruint 1.20.0 and serde_json 1.0.151 independently emits the same two unlinked section hashes as the earlier 1.18.0 ruint candidate. The serde_json build has matching panic coordinates at read.rs 570 and de.rs 1434 and 1445. These coordinates are shared by several versions and do not identify an exact historical release. Full ELF names are used during symbol resolution before dropping numeric ThinLTO suffixes for display.

* A section with 132 zero bytes in the object has 33 PC32 relocations to the same caller. For each naturally aligned candidate in .rodata, compute all 33 words from the current caller address, source addends, per-word offsets and proposed table base. Exactly one complete sequence matches for each caller. Neither measured table operand is read to propose a location.
* First exclude all four measured functions from the external-reference scan. For each modeled helper use complete FDE length and non-relocation bytes, then the closest outside call or address reference to distinguish repeated instances. Require the 256-bit power-of-two parser as a callee of FromStr. The invalid_type, invalid_value and subtraction-overflow GOT entries are disambiguated by their independent message references.
* Direct matches of the 1,484-byte StrRead::parse_str and two 207-byte error routines failed. Eight independent 775-byte peek_invalid_type callers agree on the same GOT slot for parse_str. The qualified parse_integer caller supplies the peek_error and error branches. The end_map and end_seq calls confirm peek_error, and fix_position confirms error. Those three callee bodies remain unresolved.
* Choosing the closest outside references to the compiled 103-byte drop glue leaves 35 unequal bytes in ten fields. Restricting them to four-call cleanup sequences at 13-byte intervals still leaves 35 misses. Instead, find two other callers in each neighborhood sharing parse_integer, both container terminators and fix_position. Require agreement on the normal-path branch and the four exceptional-path branches separately, including matching unwind and panic-in-cleanup exits. The first pair uses separate 103-byte helpers. The second uses one 258-byte helper for both paths. These are placement witnesses and add no helper credit.

The final comparisons include all 24 PC32, 32 PLT32 and 28 GOTPCREL fields. Changing each to the next candidate or shifting a unique address by eight bytes rejects all four with 168 unequal bytes.

## Offline replay

Follow the [MessagePack packet](../RE-002-node115-ruint-msgpack-link/README.md#offline-replay) through its Cargo builds, retaining the shell variables and dependencies. Only the mx151 matrix objects and lock are read by this comparison. Use Python 3.11+ with pyelftools 0.33.

```sh
packet=$r-ruint-json-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps" "$tmp/mx151/Cargo.lock"
```

Two separate target directories reproduced these files.

```text
3468ae756fbdad266ec74c182e3621bbe74863b997e533808c7a027f4ac96232  linked-code.bin
d4fd1870bdb757e81a2d029697845fa74814ed8e7362ca6a8ec410f5e0f63b58  linked-tables.bin
8f06ad35a1f2790e73c8db9d17d52dd66c6ecd41def83be8425d9353d0dee2c1  linked-comparison.json
```
