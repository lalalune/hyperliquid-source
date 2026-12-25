# RE-002 #3929 · ident_case and the tagged envelope map ABI

Vendored-crates, local23-ident-case. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `67e4c2e9fbab12b463dc5025c96ea566b0611673`.

## Where naming happens

The independent source at `src/node115-db/vendor/ident_case-1.0.1/Cargo.toml`
declares MIT/Apache-2.0. Its src/lib.rs defaults to None, which copies field
names unchanged. In darling_core-0.23.0 src/options/core.rs, a struct gets
the default rule. In input_field.rs, with_inherited applies it when an
explicit attribute name is absent. This matters for the EnvelopeArgs struct
in alloy-tx-macros-2.6.1 src/parse.rs. In particular, the accepted field
spellings include tx_type_name and arbitrary_cfg with underscores preserved.
The facade requirement is darling 0.23, whose 0.23.0 manifest pins core
0.23.0. The core requirement for ident_case is semver 1.0.1.

The alloy-consensus-2.1.1 src/transaction/envelope.rs input supplies four
options and omits serde_cfg. In the inspected macro src/lib.rs this selects
all(), passed through expand.rs into serde.rs. The key is explicitly
`type`. VariantKind explicitly renames Typed to ty and formats the value in
lowercase hexadecimal. Neither wire string identifies a casing algorithm.
The macro also has a borrowed serialization path. These sources are a
comparison model only. No target build graph, exact expansion, host crate
version or linked ident_case code follows from the match.

## New consumer binding

Prior packets RE-002-node115-local23-darling-core-proof and
RE-001-node115-harness-units-b gave the outer calls and the map helper's
identity respectively. This replay joins them through all five intermediate
writers and follows the two consumed slices to the byte writer. All addresses
are ELF VAs in hex. The log gives the two direct calls per row, the caller's
error branch destination and both modeled fragments.

* The stack object passed in RSI starts at RSP+140 for Legacy and RSP
  otherwise. Legacy saves RSI in RBX and restores it to RDI at 298850c on
  the selected path. The other four forward RSI directly in RDI. All clear
  ESI before calling 260fbd0, disabling the SIL-dependent overflow edge.
* Only offsets +20/+28 and +30/+38 supply the strings on the examined
  path. The first two pairs contain TaggedTxTypes and the variant name.
  The delegate at +40 goes into RBX. When byte [RBX] differs from 1, byte
  [RBX+1] equal to 1 skips the comma. Otherwise the helper attempts a comma.
  It sets the second byte to 2 before sending the key and value in RDX/RCX
  at 260fc38 and 260fc64, separated by a colon.
* 25bf160 brackets each slice with quotes. Its RELATIVE slot 64e13d8
  selects 946dcc. Every byte in these ten slices indexes zero, so the
  nonempty slices take the bulk write at 25bf25a to 22f2f70. The fragment
  model assumes successful writes and the observed calling convention.
  Serde 1.0.228 src/private/ser.rs independently orders tag before
  variant_name in serialize_map.
* Four nonzero write results converge at 260fc82. The RELATIVE call
  through 64e13c8 targets 5c54780, which stages 1 and the input pointer
  and requests 0x28 bytes. On normal return the map helper yields EAX=1
  and the returned pointer in RDX. Success gives EAX=0 and the delegate
  in RDX. All five callers move RDX to RAX and test the saved low bit.
  The four typed error edges return immediately. Legacy conditionally
  calls [RCX+20] while preserving the result in RBX.
* Swapping both complete pairs in the four load displacements in memory
  retains valid strings and lengths. The same decoder produces
  `"0x4":"type"` for Eip7702, rejected against `"type":"0x4"` after
  digest validation. All five original pairs agree.

## Offline replay

From repository root using Python 3.12.14, Capstone 5.0.7 x86-64 Intel
detail and pyelftools 0.33 on macOS arm64.

```sh
p=research/work-items/RE-002-node115-local23-ident-case-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The two FDE ranges use the shared zR CIE's PC-relative signed four-byte
encoding. The log hashes the unmasked map range and the source digests
in read order. No catalogue differences, builds or captured execution
are used. The selected paths leave the underlying sink, alternate Legacy
preparation and runtime state unverified. No equivalence or gate credit.
Can independent host build records establish which derive dependencies ran?
