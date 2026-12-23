# RE-002 #3929 · tokio-util Builder::new_read and h2 cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `d032b0fd2b33daa7382533c73e57dfc624779fd9`. Static only.
This packet adds an object export, verifier, offline output and manifest.
No registry or gate changes.

## Coordinator candidate

Upgrade existing foundation / vendored-crates row
`node115-w2-thinlto-16e4bc0` [0x16e4bc0,0x16e4d6a) from 418 to 426
equal bytes. No new extent. The original wave2 object differs at 44 bytes.
The external-slots comparison already accounts for nine relocations. Its
three remaining four-byte fields differ in 4, 2 and 2 bytes respectively.
The zero high bytes of both short forward displacements already agreed.
The verifier computes all twelve expressions from scratch using S+A-P
(slot address for GOTPCREL), with no final mask or target operand input.

## Observations and interpretation

* RE-002-node115-vendor-inventory lists poll_buf.rs and length_delimited.rs.
  RE-002-build-provenance records two tokio-util paths beginning with the
  vendor prefix at file offset 0x43663a and no version. The constructor
  location points to the latter file. The published 0.7.11 object has a
  111-byte build path versus 78 bytes in #115. Follow its absolute file
  relocation and use the suffix under the observed vendor root. Exactly
  one ELF RELATIVE record matches that path, length and (1047,49) at
  0x64c70e0. This is the checked length-field multiplication. The PC32
  field at +345 references that record. No data identity credit.
* Wave2 records 241 and 227 independently match outside compiler RELA
  fields. The h2 with_max_recv_frame_size call at 0x1717b5f names the
  exact new_read symbol. The Codec destructor at 0x16e67dc names the
  same FramedWrite drop symbol as both constructor PLT32 relocations.
  Only this disjoint destructor supplies the helper address 0x16e6900.
  Both it and 0x2c93a90 match the 145-byte helper outside 12 fields.
  Substituting the second wave20 hit fails the constructor comparison.
  Peer residuals remain 21 and 34 bytes. No peer or helper upgrade.
* Check actual PC-relative FDE starts, ranges and LSDA pointers against
  work/index/node-115-fde.tsv coordinates, decode instructions and internal
  branches. The constructor's 48 exception bytes agree exactly. The two
  cleanup ranges in offline.log cover the multiplication panic and
  allocation error calls respectively. Their landing pads pass distinct
  stack slots to that same destructor before unwind resumes. The assignment
  of Rust types follows the rebuilt symbols. No execution or full CFI claim.

## Replay from repository root

Use the existing licensed RE-002-node115-thinlto-wave2-census/w2a harness
and its licenses.json in the parent packet. Its Cargo.lock SHA-256 is
`1bb8bb0c0f674ca880451052cbc2d9a81b643ad0f38324dca4d93e1b38b5c0a8`.
It pins tokio-util 0.7.11 (crate SHA-256
`9cf6b47b3771c49ac75ad09a6162f53ad4b8088b76ac60e8ec1455b31a189fe1`),
tokio 1.44.2, h2 0.3.26 and bytes 1.11.1. Rust 1.95.0
(59807616e), ThinLTO, release overflow checks and tikv-jemallocator.
These pins reproduce this specialization. Historical lock, local edits,
private behavior elsewhere and poll_buf source identity remain open.

```sh
set -eo pipefail
p=research/work-items/RE-002-node115-dep-vendored-crates-tokio-util-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" | cmp - "$p/offline.log"
# Optional object regeneration with populated Cargo cache
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j2 --offline --locked --release \
  --target x86_64-unknown-linux-gnu --target-dir work/tu \
  --manifest-path research/work-items/RE-002-node115-thinlto-wave2-census/w2a/Cargo.toml
python3 "$p/verify.py" work/tu/x86_64-unknown-linux-gnu/release/deps | cmp - "$p/object.json"
```

object.json retains hex and ELF RELA tuples (offset, type, addend,
symbol). Anonymous LLVM names and path lengths may depend on build
environment. Default replay needs pyelftools, Capstone and the node.
It rejects the alternate helper, a corrupted source column and a changed
landing pad. The external address book is inherited from
RE-002-node115-thinlto-external-slots-link/bindings.json.

Initial offline build lacked arc-swap. The same locked command without
--offline populated the cache before timing out. Offline retry and export
comparison passed. make doctor passed. make verify failed before packet
registration on a pre-existing digest mismatch for
src/node115-agent-erase-state/nonce.rs on the tested base. An earlier
checkout stopped at tools/node115_lu_bintableinit_caller_6sites.py.
