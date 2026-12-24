# RE-012: release records of the node, 0x15a20a0

[#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), component node-runtime. Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work only. The harness is compiled, never run, and has no shell, file or network code.

## Result

| Function | Bytes | Outside fields | Fields | Frame, CIE, personality, LSDA |
| --- | ---: | ---: | ---: | --- |
| 0x15a20a0..0x15a37fe | 5,982 | 5,406 of 5,406 | 144 | equal |

[The harness](harness/src/main.rs) is built by an ordinary `cargo build --release` (Rust 1.95.0, ThinLTO, 16
units, overflow checks), without diagnostic flags. The only call is at 0x5a36176 (slot 0x64e1450) in 0x5a35f50.

## What the function does

Arguments: which binary is wanted, the chain byte, the directory on the server, and an optional record whose
number at +0x10 is compared with the hardfork version of the downloaded metadata. The result holds the address
to load, up to two signed uploads, the index, a flag and the expected 32-byte hash.

| Kind | Metadata, read by | Address of the binary | Hash | Flag at +0x128 |
| --- | --- | --- | --- | --- |
| node | `<dir>/<index>/node_metadata.json`, 0x1586340 | `<server>/<dir>/<index>/hl-node` | from the metadata | 1 |
| hotfix | no path, 0x15876f0 | `http://<publisher>:4005` with request kind 3 | from the metadata | 0 |
| visor | `<dir>/<index>/visor_metadata.json`, 0x1585990 | `<server>/<dir>/<index>/hl-visor` | from the metadata, or none after an error | 1 |
| publisher binary | `<name>_metadata.json`, 0x1586d10 | `<server>/<name>` | see step 3 | 0 |

1. Node and hotfix: a failed download gives `invalid metadata: {}`. A state with a higher hardfork version than
   the binary gives `state hardfork version {} is newer than binary hardfork version {}`.
2. Hotfix: the index in the metadata must be higher than the current one, otherwise `index did not increase:
   {} <= {}`. Chains 0 and 1 have no publisher address and give `skipping binary download`.
3. Publisher binary: the metadata must name the wanted binary, otherwise `unexpected publisher binary: {}`. For
   the visor (value 3) every error is printed as `invalid publisher visor metadata: {}` with the index,
   and the record is returned without a hash. For the other binaries it is returned as an error.
4. An error for the visor kind is printed as `invalid visor metadata: {}`, and the record has no hash.
5. The server is the optional string at +0x130 of the lazy settings 0x64f0210, or the default of the chain.

Every printed value is limited to 10,000 bytes. The name of a publisher binary comes from
[0x1549610](../RE-001-node115-foundation-publisher-role-path/). The four downloads are in
[their own packet](../RE-012-i3912-signed-indexed-download/), their stand-ins here only have the same signature.

## What the source form decides

| Change from the harness | Bytes | Observation |
| --- | ---: | --- |
| none | 5,982 | equal |
| visor: download inside the function that prints the error | 5,988 | the path text stays alive during the print, so three stack slots move |
| publisher binary: name used by reference in the same statement | 5,982 | two copies of the address text are exchanged |
| the same name bound with `let` first | 6,023 | address and name exchange their slots, one more landing pad |
| visor and node: index before the directory in the argument list | 5,982 | the index is stored before the directory |

The second and third row show that the name of the publisher binary is moved into the call and its storage
lives until the record is built. The harness writes this as a `match` with one arm. Other forms with the same
storage are possible.

The harness clears a field that is already empty in two arms (`release.node = None`). This keeps a copy of the
address on the stack, as in the node. What the node does there is unknown.

## Check

[check.py](check.py) uses the comparison of [the signer checks](../RE-012-i3912-upload-signer-quorum/): every byte
outside the relocation fields, the complete unwind record, and the target of each field (lazy records, texts with
their length, vtables, jump table, Locations by file, line and column, callees). Of the 25 callees
compiled here, 19 equal the node body outside their fields. The other six are stand-ins. See
[offline.log](offline.log). All 118 controls (changed bytes, exchanged callees, changed operands) are rejected.

```sh
P=research/work-items/RE-012-i3912-release-records
python3 -B $P/check.py --build work/release-a | diff - $P/offline.log
python3 -B $P/check.py | diff - $P/offline.log
python3 -B -m unittest discover -s tests -p test_release_records_115.py
```

Two builds in new directories gave the same bytes. Needs Rust 1.95.0 and the locked crates in the Cargo cache.

## Limits

Names of types, fields and functions are inferred. The initialisers of the lazy values are placeholders. The meaning of
the flag at +0x128 is not established. The caller is not reconstructed. Placement of relocated operands in a
whole ELF is not claimed. No gate changes.
