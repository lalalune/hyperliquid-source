# RE-002 #3929 — alloy-eip7702 source discrimination and caller on #115

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope is the already registered foundation window `node115-i8595-al-143c5e0`.
Coordinator candidate for stronger attribution and link evidence, zero new bytes.

## Observed

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build record](../RE-002-build-provenance/provenance-115.json) agree with the
ELF's unversioned z_vendor directory at file offset 0x442d15. Two RELATIVE
records point at the full 68-byte path at 0x442cf8. The checked subtraction
at 0x143ce6f branches on borrow to the location load at 0x143cf6c and the
subtraction-overflow call. Its location is 212:24. A separate load into r8
at 0x17693ed in the catalogued authorization wire conversion references 155:23.

The [prior census](../RE-002-i3929-alloy-rlp-vendor-census/census.json)
reports a 0.6.4 source match. Its stored decoder section agrees byte for
byte with a fresh 0.6.3 build, including the ten empty relocation fields.
The published files differ as follows. Archive hashes are pinned in replay.py,
and offline.log records archive VCS revisions and file hashes.

| auth_list.rs operation | #115 line | 0.6.3 | 0.6.4 |
|---|---:|---:|---:|
| parity conversion | 155 | 155 | 168 |
| consumed length subtraction | 212 | 212 | 225 |

The fresh object independently emits 212:24 with a relative source name
of length 16. The target uses an absolute path. The 0.6.4 source moves both
expressions by 13 lines. This favors the 0.6.3 layout among these two pins.
Other releases, local edits and shared source ancestry remain possible.
There is no demonstrated private modification or exact node Cargo.lock.

## Native boundary and placement

The labels below are inferences from the catalogue and rebuild. replay.py
reads six real .eh_frame entries, checks the CIE pointer encoding, decodes
their extents and checks selected control flow. The TxEip7702 decoder
at 0x1427e80 calls the Vec decoder at 0x1429a90 via 0x142827f. Its loop
checks for empty input at 0x1429cd2. The sole .text FF 15 reference to
0x64df8d0 calls SignedAuthorization::decode via RELATIVE at 0x1429ceb.
RDI points to rsp+0xa8 for the result and RSI to rsp+0x20 for the cursor.
A nonzero result tag branches to 0x1429d89. The append path computes
a 136-byte stride (index shifted by 7 plus eight times index). This scan
does not enumerate arbitrary indirect calls or prove runtime reachability.

For [0x143c5e0,0x143cf79), 2,417/2,457 bytes agree raw. Apply S+A-P
with A=-4 at all ten source fields. The five memcpy GOT references use
GLOB_DAT 0x64df508. Three PLT32 calls resolve directly to the prior ruint
decoder at 0x143c180. PC32 selects 0x63f5380 and the last GOT reference
uses 0x64df848 pointing to 0x1681e40. All 2,457 bytes then agree without
masks. This uses known target placements. It does not reproduce linker
layout, dynamic libc resolution, transitive helper relocations or data.

The 0.6.3 archive lock selects alloy-primitives 1.4.1, alloy-rlp 0.3.8 and
ruint 1.17.0. Its ThinLTO ruint helper is **682 bytes vs 681**. The prior
ruint 1.21.1 comparison has 661/681 raw equal with differences confined
to relocation fields. A separate release build without cross-crate ThinLTO
(`cargo +1.95.0 rustc --locked --release -j2 --lib -- -C overflow-checks=yes --emit=obj`
in the extracted crate) produced a 2,477-byte decoder. These are candidate
build settings only. No gate, full crate or whole-node equivalence follows.

## Evidence

From repository root, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Default static replay uses the
retained census body and metadata. The extended replay also checks both
MIT OR Apache-2.0 crates.io archives and the freshly compiled object,
including relocation symbols. No binary is run by the probe. The control
flips a bit in the target copy at +355, inside a previously masked field,
and requires the same comparison to reject it there.

```bash
d=research/work-items/RE-002-node115-dep-vendored-crates-alloy-eip7702-proof
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py"
# Optional public build input preparation if absent
mkdir -p work/7702
for v in 0.6.3 0.6.4; do
  curl -fsSL "https://static.crates.io/crates/alloy-eip7702/alloy-eip7702-$v.crate" -o "work/7702/$v.crate"
done
# With locked Cargo inputs cached (omit CARGO_NET_OFFLINE on first fetch)
CARGO_NET_OFFLINE=true bash "$d/build.sh" >work/7702/rebuilt.log
diff -u "$d/offline.log" work/7702/rebuilt.log
```
