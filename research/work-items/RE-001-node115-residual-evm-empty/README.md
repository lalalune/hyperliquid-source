# RE-001 #3929 | What does the evm_db marker at 0x38c3aa0 write?

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Empty attribution in the S3 residual ledger. One EVM FDE at 0xe338e8,
[0x38c3aa0,0x38c3e6e). Source base 23bcf665fa.

## Evidence and interpretation

The [EvmState comparison](../RE-011-evm-state-json-4344cf0/README.md)
left the marker open. The caller at 0x4344cf0 references `evm_db` at
0x7caadd and calls 0x4713ba0. At 0x4344d94 it passes rsp+7 and then the
serializer to the call at 0x4344d9c. Success continues to `block_hashes`
at 0x7caae3 and the entry call at 0x4344dc3. The checker retains this
caller sequence and resolves each key and call separately.

Inside the marker, the indentation depth at +24 increases and the flag at
+32 clears. The two quote writes at 0x38c3b8f and 0x38c3bc4 surround a
call to 0x46708b0 with the seven bytes `NoEvmDb` at 0x7a0323. The next
separator is 3a 20. The depth overflow path refers to 0x646ed90 with
serde_json/src/ser.rs line 2022 column 9. The compiled location has the
vendored path and the same coordinates. The paths differ.

The Rust model derives Serialize for an empty struct variant. This matches
a pretty JSON object with one key `NoEvmDb` and an empty object as its
value. A unit variant would serialize as a string. The caller and key
support EVM ownership. The original enum, its other variants, the exact
receiver type and runtime database configuration remain unknown.

## Comparison

Two clean builds use the locked [writer harness](../RE-006-node115-orderbook-twap-writers/harness)
with its existing dependencies, replacing the driver only in work/. Taking
the address of collect_str keeps the escaped contents routine shared.
In exploratory builds using the RE-011 manual variant writer with no
receiver black box, retaining only the marker and wide reserve gave 869
bytes at 16 CGUs and 1,222 at one CGU. With collect_str at 16 CGUs that
writer gave 974. The registered build uses the derived implementation.

[bodies.bin](bodies.bin) contains the entire unmodified 974-byte STT_FUNC.
[comparison.json](comparison.json) records both hashes, all raw differences,
relocation offsets and destinations, FDEs, caller context and helper
controls. Raw agreement is 919/974. The only exclusions are 17 four-byte
RELA fields with addend -4 (PC32, GOTPCREL, PLT32). All 906 remaining
bytes agree. Each destination must also resolve correctly. The checker
rejects a shifted address, a truncated target and a one-bit mutation at
each byte. The CFI program agrees including padding. FDE placement differs.
There is no LSDA for this extent.

The 142-byte reserve at 0x43bd910 and 552-byte escaping helper at 0x46708b0
agree on 130/130 and 512/512 bytes outside relocations. The helper edges
are checked independently. The escape table at 0x946dcc and hexadecimal
digits at 0x946ecc match all 256 and 16 object bytes via their dynamic
slots. No additional windows for the helpers, data or caller. The remaining
allocator graph, imports, paths, global placement, raw identity and full
component acceptance stay open.

## Reproduce

From the repository root, use a fresh work folder two levels below the
root for each pass as shown. The script runs cargo +1.95.0 offline with
the locked release profile, ThinLTO, 16 CGUs, overflow checks and four
jobs. The compiler can warn that the probe never constructs the variant.
No compiled executable is run. The checker requires Python 3, Capstone
and pyelftools.

```sh
p=research/work-items/RE-001-node115-residual-evm-empty
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/i12empty
python3 "$p/check.py" work/i12empty
objdump -d -Mintel --start-address=0x38c3aa0 --stop-address=0x38c3e6e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4344cf0 --stop-address=0x4344dc8 artifacts/node/115/hl-node
```

Registration used `python3 "$p/check.py" work/i12empty --register` and
`make catalogue` with the fp-evm shard. The checker rejects overlaps
with any different registered window.
