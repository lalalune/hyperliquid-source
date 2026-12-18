# RE-012 #3927 | Alert flag and time-lock record readers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Node-runtime. Reference 57a0c00641 plus the
[reader comparisons](../RE-012-node115-gossip-reader-50db930/README.md).
MIT reconstruction. The scope is the node's alerter inputs. No visor
binary or captured program is run. No acceptance change.

## Evidence

The [alerter gate](../RE-012-node115-nonvalidator-mode2-startup-route/alerter-gate/README.md)
previously inferred Option<bool>. At ELF VA 0x5a69ea0 the path template at
0x435d62 ends in `hyperliquid_data/spawn_visor_time_lock_alerter`.
The direct call at 0x5a69ee1 reaches 0x50dad90. The first probe through
0x64e0950 uses the original path. Failure returns payload 2. A positive
probe expands the path through 0x64e0948 and tests it again. A second
failure constructs the missing-file diagnostic. Binary success at
0x50db036 loads a byte from result +1 after testing tag 9. Both success
paths write the payload at +1 and tag zero at +0. Tag 1 instead carries
an error at +8. The caller checks that tag at 0x5a69ee6 and loads the
payload at 0x5a69f0c. The JSON wrapper 0x5258670 calls 0x525f900.

The [monitor](../RE-012-node115-time-lock-monitor/README.md) calls
0x50dcaa0 at 0x5a36d91 and 0x5a37b36. This reader expands before testing
the path. It writes tag 2 at +45 on error, including at 0x50dcc56 and
0x50dccd1. Success copies the quorum byte at +45 at 0x50dcd08 and
0x50dcdc8. Masking that byte would erase the distinction. The model
uses two adjacent bools after 12 bytes of time storage and 32 bytes of
hash storage. The four names are contiguous at 0x91f9b7. The JSON
wrapper calls 0x526b810. Neither the date nor hash decoder is compared.

Both readers use a final extension check against rmp at 0x91c30a,
the same two file read slots and four error adapters. The JSON paths
reject trailing non-whitespace with 0x5259050. The MessagePack paths
set a depth of 32 and call 0x4788360 and 0x4a37250 respectively.
The generic decode_value boundary in optional.rs keeps the flag decoder
out of line. Its implementation remains unverified.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12, pyelftools 0.33, Capstone 5.0.7 and GNU binutils.

```sh
d=research/work-items/RE-012-node115-time-lock-readers-50dad90
for x in a b; do
  bash "$d/build.sh" work/time7$x
  bash "$d/build.sh" work/enable7$x flag
  python3 -B "$d/census.py" --build work/time7$x --flag work/enable7$x
done
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node115_time_lock_files tests.test_node_runtime_node_time_lock_directory_115
bash "$d/build.sh" work/default7 flag default
nm -SC work/default7/target/release/ip-config-reader | grep 'model::optional'
objdump -d -Mintel --start-address=0x5a69e60 --stop-address=0x5a69f30 artifacts/node/115/hl-node
```

[build.sh](build.sh) reuses the MIT locked workspace of the
[IP config reader](../RE-012-node115-ip-config-reader/README.md).
Release ThinLTO, checked overflow, jemalloc, five model CGUs,
serde_json raw_value and unbounded_depth. The flag profile inlines
the generic reader into optional and uses RUSTC_BOOTSTRAP=1 to set
-Zdefault-visibility=hidden only for the reload crate. Default visibility
gave an 853-byte reader with a six-byte indirect call in place of the
five-byte direct call at 0x50db02a. The earlier fully inlined boolean
probe gave 992 bytes. These choices reproduce the probe and do not
identify the original compiler flags.

## Implementation and comparison

[census.json](census.json) retains the raw target and source hashes,
object bytes, relocation symbols, difference offsets, ordered bindings
and unwind comparisons. [offline.log](offline.log) includes both builds.
Supply --write with a pair of builds to refresh exports. Only the two
readers are exported by build_delta for tools/register_census_delta.py
and the node-runtime shard. Both serde_json helpers remain uncredited.

| ELF interval | FDE | Raw equal | Outside fields | Fields | LSDA |
| --- | --- | ---: | ---: | ---: | --- |
| 0x50dcaa0..0x50dce19 | 0x131ad5c | 803/889 | 793/793 | 24 | 0x38c7cc |
| 0x50dad90..0x50db0e4 | 0x131ab24 | 754/852 | 744/744 | 27 | 0x38c6cc |
| 0x5258aa0..0x5258bb5 | 0x1337cec | 260/277 | 257/257 | 5 | 0x39c160 |
| 0x5258670..0x525877e | 0x1337c38 | 254/270 | 250/250 | 5 | 0x39c110 |

Each complete post-LTO symbol aligns with one overlapping FDE. Only
four-byte PC32, PLT32 or GOTPCREL fields with addend -4 are excluded.
Each is bound to its target VA or dynamically resolved slot. Three
reader literals are checked against the linked probe. CFI matches
outside the CIE backlink, initial PC and LSDA pointer. Both readers'
32-byte LSDAs and both wrappers' 20-byte LSDAs match. All 2,288 low-bit
flips and eight extent changes fail.

## Limits

Path expansion, file metadata and display are probe substitutes.
record.rs intentionally uses layout stand-ins for time and hash.
The wire decoders, remaining call targets, log sinks, directory traversal
and whole-program unwind context remain outside the comparison.
The [independent JSON reader](../RE-002-node115-elf-json-struct-readers/src/first.rs)
already matches 0x526b810 with Time and Hash<32> models and only the
quorum flag defaulted. The flag wrapper at 0x5258670 already has a
dependency row. Neither is counted here. Next compare the MessagePack
record decoder at 0x4a37250 against those fields.
