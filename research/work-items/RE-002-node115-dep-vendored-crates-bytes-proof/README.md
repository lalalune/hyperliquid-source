# RE-002 #3929 · bytes Debug callers in Linux x86-64 node #115

Base `6990db6907c5f0c2f17abdb2401d9f75268feab0`. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does released bytes code reproduce calls into the private BytesRef formatter
outside the previously linked bytes block?

## Observations

Three complete .text FDEs matched at all 90 bytes. Neither windows nor
extent_mismatches in the base byte-coverage catalogue overlapped these ranges.
The seed catalogue had no items. These are candidates for coordinator review.

| Start | End exclusive | Receiver in probe | Call | Bytes |
| --- | --- | --- | --- | ---: |
| 0x179b750 | 0x179b76d | &Bytes | 0x179b762 | 29 |
| 0x17a2320 | 0x17a233d | &Bytes | 0x17a2332 | 29 |
| 0x17aab40 | 0x17aab60 | &&Bytes | 0x17aab55 | 32 |

Starting from GOT xrefs and work/index/node-115-fde.tsv, the verifier reads
the actual .eh_frame CIE encoding and PC-relative FDE starts and spans.
Each linear path reserves 24 stack bytes. The third first dereferences RDI.
All copy 16 bytes from receiver+8 to RSP+8, pass that address in RDI,
preserve the formatter argument in RSI through call setup, then restore
RSP and return the call result. No conditional edges or padding are included.

[bytes-block-link](../RE-002-node115-bytes-block-link/linked-comparison.json)
supplies the prior symbol assignment and linked digest. We recheck the 440-byte
callee at 0x161b860 and its FDE, then locate the unique .got R_X86_64_RELATIVE
entry for it at 0x64e1ab0. Each newly compiled section has one GOTPCREL
relocation naming that BytesRef Debug implementation apart from Rust's hash.
Write slot minus 4 minus field VA to the signed disp32, then compare every
byte and independently decode each target call. No masked or unresolved fields
remain in these three callers. No new credit for the callee, GOT or unwind data.

## Source and limits

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) agree with all
seven z_vendor/bytes paths, first at file offset 0x431452, version absent.
No z_forks/bytes/ literal was found. The formatter files themselves do not
appear among the seven. In bytes 1.11.1, src/fmt/mod.rs wraps self.as_ref()
in private BytesRef and src/fmt/debug.rs applies this to both Bytes and BytesMut.
The matches support the slice layout and forwarding behavior. They cannot
identify unique Rust receiver types, enclosing packages, a unique version,
the original features or flags, or exclude local changes elsewhere.

The MIT source in src/node115-l1-block-number-precompile/vendor/bytes-1.11.1
reports upstream Git 417dccdeff249e0c011327de7d92e0d6fbe7cc43.
The pinned Cargo checksum manifest verifies all 48 files and its package
checksum agrees with the prior archive record. No archive was downloaded or
rehash of a compressed archive performed. The local directory is a replay
input, not evidence of the node's Cargo graph. See its LICENSE for terms.

## Offline replay

From repository root with Python 3, pyelftools 0.32, Capstone 5.0.7 and
rustc +1.95.0 on Linux x86-64, run

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-bytes-proof
mkdir -p work
python3 "$p/verify.py" >work/bytes-replay.log
diff -u "$p/offline.log" work/bytes-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier invokes rustc directly with edition 2021, std for bytes, -O
and overflow checks. Ordinary lib object emission gave only 6 and 9 bytes.
ThinLTO cdylib emission with saved objects exposed both matching sections.
This comparison changes the output type too, so it cannot isolate LTO as
the cause. No compiled artifact runs. The log retains source hashes and
linked hex. For each target body the comparator must reject separate
in-memory mutations to the receiver displacement (+8 to zero) and GOT
displacement (toggle bit 3). No registry or gate changes.
