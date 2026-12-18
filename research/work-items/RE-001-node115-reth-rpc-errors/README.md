# RE-001 #3929 · Transaction and pool errors to RPC error objects

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d99a5f4af9, foundation allocation, vendored-crates. Can the two
unattributed S3 FDEs that convert transaction errors to RPC objects be
reproduced together with their cleanup? Addresses are half-open ELF VAs.

## Observations

[Offline output](offline.log) records calls at 0x5bdc462 and 0x5bdc5c1
inside [0x5bdbf30,0x5bdcfbf) through RELATIVE slots 0x64ec270 and
0x64ec278. The first destination calls the second through the same slot at
0x5bdd0b8. The [records](records.json) give FDE offsets, body digests,
exception tables and every displacement field.

* 0x5bdcfc0 subtracts 38 from the leading word and selects index 11 on
  borrow. The 14 signed displacements at 0x941bcc agree with every object
  branch destination. Index 11 moves 80 bytes for the nested converter.
  Index 3 (word 41) stores -32003. Index 13 (51) formats through vtable
  +32 and stores tag 6 with -32603. Remaining direct cases use tag 7
  with -32000. Word 49 would collide with index 11 and is excluded from
  the model. No malformed enum values are executed.
* 0x5bdd2f0 tests for 22 and 37. Tag 22 copies 32 bytes from +8, formats
  via 0x64ec268 and calls 0x5bda990 with code 3. Null first payload word
  gives absent data, otherwise +16/+24 supply pointer and length even for
  length zero. The helper's LEA at 0x5bdaa39 resolves to 0x64bee70,
  pointing to z_forks/reth-rpc-server-types/src/result.rs at 0x43804f.
  See the [helper study](../RE-002-node115-dep-forks-reth-rpc-server-types-proof/).
  Tag 37 dispatches through +88. For ordinary cases mask 0x100c343
  selects tags 0,1,6,8,9,14,15,24 for -32000, otherwise -32003.
  The formatter slot 0x64ec258 resolves to 0x5bd8880. Its table entries
  1 and 10 lead to the checked strings "nonce too high" and "gas limit too high".

## Inference and implementation

Those edges and the shared 38/14/20 variant shapes in the
[display study](../RE-005-node115-action-eth-display/) support reth-style
dependency conversion. The precise crate, revision, source names and
variant payloads remain open. The [Rust model](refine.rs) uses bytes
1.11.1 for the optional revert payload. Unobserved fields, the u128
alignment carrier, trait slots before +88 and the nullable data and code
records are layout probes. External Rust declarations preserve separately
compiled boundaries. The pool's tx_convert corresponds to convert,
compared independently in the same object. The rpc_err wrapper represents
a call boundary only.

An initial transaction probe without the nested owned reason gave 882
bytes. A Cow probe with default inlining gave 859. Raising LLVM's cold
callsite threshold to 55 inlined the unwind deallocation and produced 896.
This flag is experimental. With 11 halt reasons the transaction drop was
239 bytes. With 20 and String at index 10 it matches all 226 outside
relocations. A catch-all pool arm gave 822 bytes and branch tests.
Enumerating the ordinary variants gave the 804-byte switch.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. [Build](build.sh) uses rustc +1.95.0 -O, overflow checks,
four units, ThinLTO, saved objects and a no-op linker. Locked offline
dependencies come from the sibling revert-decode and secp-global-contexts
packets. Only compile and static reads, no captured or probe execution.

```sh
p=research/work-items/RE-001-node115-reth-rpc-errors
for d in work/i6a work/i6b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.check"
  diff -u "$p/offline.log" "$d.check"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For initial capture use --record work/i6a and --register work/i6b
before make catalogue. Registration uses vaults_registry_i3925.upsert_windows.

## Results and limitations

| FDE | Raw equal | Fields | Equal outside fields | LSDA bytes |
| --- | ---: | ---: | ---: | ---: |
| 0x5bdcfc0..0x5bdd2e4 | 726/804 | 25 | 704/704 | 68 |
| 0x5bdd2f0..0x5bdd670 | 829/896 | 23 | 804/804 | 76 |
| 0x5bdd670..0x5bdd6f2 existing boxed drop | 121/130 | 3 | 118/118 | 12 |
| 0x5bdda30..0x5bddb12 existing transaction drop | 214/226 | 4 | 210/210 | 20 |

Two new normalized-only windows, zero raw-equal or unmatched among those
two. The helpers carry no new credit. rpc.bin concatenates complete
compiler sections in row order. Only four-byte ELF PC32, GOTPCREL and
PLT32 fields with addend -4 are masked. The verifier checks their resolved
destinations separately, compares all four LSDAs raw and rejects an opcode
flip, truncation, LSDA mutation and each displaced target per body, plus
14 separate jump mutations. It checks raw writer/debug table data and
selected RELATIVE addends. Remaining gaps include dynamic dispatch targets,
full vtable contents, formatter and RPC helper identity, allocator,
CIE/CFI and linked layout. No gate change. Next resolve the outer
converter at 0x5bdbf30 and its 37-way dispatch.
