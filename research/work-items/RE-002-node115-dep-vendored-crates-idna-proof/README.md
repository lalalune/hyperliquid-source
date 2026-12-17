# RE-002 #3929 • IDNA source discrimination and URL caller on #115

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet scope is foundation / vendored-crates / idna. Base for packet replay
was `5b43092ef2a0c940c8779189425159777cd00627`. Static only.

## Evidence

The inventory and build-provenance records agree with the two z_vendor/idna/
offsets 0x447076 and 0x44e785. Neither supplies a version. I compared the
file suffix, line and column multisets from ELF64 RELATIVE relocations into
.data.rel.ro Rust Location records, including duplicates. The locked 1.0.3
build matches 54/54 records. Substituting 1.1.0 matches 26/54 including
all 23 punycode.rs records. The other 28 uts46.rs entries differ, e.g.
566:48 becomes 584:48. The 1.1.0 probe emits to_ascii_from_cow.
This favors the 1.0.3 source layout among these two builds. Local patches,
other releases, private behavior, original lock and flags remain unknown.

The URL source-link Host::parse FDE calls through 0x64e8aa0 at 0x5d0c0c1.
R8:R9 (low:high) encode the URL mask reconstructed from controls through
space, DEL, ASCII capitals and the URL punctuation set. The two zero stack
arguments agree with Allow and Ignore in domain_to_ascii_cow. The registered
wave19 to_ascii calls through 0x64e8a98 at 0x2ea26ce. Each slot has one
ff15/ff25 RIP-relative encoding hit in .text, verified on a decoded boundary.
This scan excludes register calls and other encodings.

Two additional attribution leads follow from the 1.0.3 symbol comparison.

* 0x2e9ef80..0x2ea198f fits process_innermost. All 17 Location references
  match as a multiset. In address order both builds call a decoder, the
  post-decode helper, check_label twice, a decoder and the same helper.
  Node calls both decoder entries from the idna-icu-smallvec census.
* 0x2ea1990..0x2ea25e3 fits after_punycode_decode. Both calls and the
  uts46.rs:1501:44 reference support this inference.

The verifier checks eight indexed FDEs against .eh_frame and walks direct
branch successors from entry, assuming call fallthrough and omitting
exception edges and indirect jump destinations. Reference lists include
cold code. The log gives instruction counts and selected edges only.
Flipping one bit of the URL call slot's actual RELA addend resolves inside
the body and fails entry membership.

The overflow census check_label and encode_into reproduce over 1,160 and
1,751 bytes with only RIP disp32 and direct call rel32 zeroed on each
side. Other helpers, data, vtables and masked destinations remain unproved.
The two inferred bodies differ in size (10,767 vs 10,832 and 3,155 vs
3,249), as does to_ascii (3,795 vs 3,712). An earlier domain_to_ascii
probe with smallvec 1.16.6 and utf8_iter 1.1.0 also missed (12,225 and
3,306 bytes for the two inferred bodies). No new registerable bytes,
runtime equivalence or gate change.

## Offline replay

From repository root with the node FDE index, rustc 1.95.0, Capstone 5.0.7
and pyelftools 0.32. The independent probe uses crates.io idna (MIT OR
Apache-2.0), idna_adapter 1.2.0, smallvec 1.13.2 and utf8_iter 1.0.4.
Cargo.lock pins the first build. build.sh changes only idna's pin and
checksum for the second. To populate an empty Cargo cache first run the
same build command without --offline. Neither ELF is executed.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-idna-proof
bash "$P/build.sh" --offline
python3 "$P/verify.py" > work/idna-replay.log
cmp work/idna-replay.log "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
