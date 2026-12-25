# RE-002 #3929 • darling_core and the five tagged envelope unwind paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment revision `1a3048ca50b0642b0019abc9224c719faa258de4`.
Shared HEAD at first inspection was `eae3a54f926bf4c525bf891cf5158a492a9f41d3`.
Git diff between these revisions was empty for the target and vendor tree.

## Consumer evidence

The new result binds each tagged serialization call to its cleanup and the
second landing pad protecting that cleanup. Prior work in
`research/work-items/RE-011-i3922-system-tx-builder-115` identified the writer.
`research/work-items/RE-001-node115-rust-core-p02-envelope-drop` identified the
shared drop. Replay reads neither packet nor a byte catalogue.

At 0x299df35 the RPC caller passes rbx+0x30 and rsp to 0x22d9da0 via
0x299df3c. The latter calls the previously identified clone at 0x22b32a0.
FDE 0x10ef0f8 uses CIE 0x103d604 and points to LSDA 0x20bb00.
The verifier decodes the signed PC-relative fields and all 36 ULEB call-site
records. It checks raw SHA-256 for the entire 2,543-byte body and the 220-byte
LSDA prefix through the call-site table. No normalization or object comparison.

Five references select the relative table at 0x5e960c. In table order the
four literal slices at each tagged call identify TaggedTxTypes, the variant,
type and the canonical hexadecimal value. The descriptor goes in rsi from
rsp+0x140 for Legacy and rsp for the other four. The following addresses
are hex. Each writer has an action-zero cleanup entry.

| Tag | Variant | Writer | Landing pad | First cleanup call target | Nested pad |
|---|---|---|---|---|---|
| 0 | Legacy | 2988400 | 22da771 | 23013d0 | 22da789 |
| 1 | Eip2930 | 298a150 | 22da707 | 2303760 | 22da719 |
| 2 | Eip1559 | 2989880 | 22da737 | 23036b0 | 22da749 |
| 3 | Eip4844 | 2989ad0 | 22da71f | 23042a0 | 22da731 |
| 4 | Eip7702 | 2989610 | 22da74f | 230fec0 if guard permits | 22da76b |

The action-one nested pads all call through slot 0x64df4c0. Legacy enters
shared cleanup directly. The others converge at 0x22da774 after local cleanup.
Eip7702 skips its call on equality of [rsp+0x1d0] and r12. The shared path
passes rsp+0x2d0 to 0x23013d0 and resumes unwinding via 0x63f0a50.

Independent normal-return loads after the 2930 and 1559 calls agree with
the first three rdi-relative loads in their respective unwind helpers after
subtracting stack base 0x140. The triples are 0x68/70/78 and 0x78/80/88.
Swapping just their two valid two-byte landing offsets in memory preserves
the table structure. The semantic check rejects 2930 at the first triple
(decimal values in offline.log), independently of the input hashes.
4844 shares 0x230fe00 between a helper subcall and a normal branch.
7702 and Legacy each reuse their cleanup target on normal return.

## Source interpretation and limits

Under `src/node115-db/vendor`, both MIT darling_core copies (0.23.0,
0.24.1) implement integer FromMeta via base10_parse in src/from_meta.rs.
Each corresponding darling manifest pins the same core version.
alloy-tx-macros-2.6.1 requests darling 0.23. Its src/lib.rs parses
EnvelopeArgs, src/parse.rs flattens VariantKind and maps ty to Typed(u8),
and src/serde.rs uses the resulting lowercase hex rename with tag "type".
The five inputs come from alloy-consensus-2.1.1/src/transaction/envelope.rs.
The source check models positive decimal literals only.

The consensus crate's bundled Cargo.lock lists alloy-tx-macros 2.1.1
with darling 0.23.0. The inspected 2.6.1 macro serializes through a borrowed
TaggedTxTypesRef. The target instead exposes TaggedTxTypes and a clone call.
The shared tag convention supports the variant interpretation. It cannot
establish an exact expansion or target build dependency. The 0.21.3 and
0.24.0 lockfile mentions and 0.24.1 vendor copy carry no target version
credit. Exact host macro graph, cleanup slot identity and runtime reachability
remain open. No new window, build equivalence or milestone credit.

## Offline replay

From repository root with Python 3, Capstone 5.0.7 and pyelftools 0.33.
The verifier only reads files. No captured execution.

```sh
p=research/work-items/RE-002-node115-local23-darling-core-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
