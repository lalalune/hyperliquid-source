# RE-002 #3929 • form_urlencoded query pair callers

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. No captured executable or probe was run.

## Evidence

Two foundation / vendored-crates candidates for coordinator review, absent
from byte-coverage windows at bba22bb63cb4b1e39516eee1911ce640fd55de4a.
No named form_urlencoded seed established these boundaries.

| Range (exclusive end) | .eh_frame FDE | Observed E8 callers |
|---|---|---|
| 0x17094b0–0x17095db | 0xcc91ec | 0x17491f6 |
| 0x27400b0–0x27401db | 0xd515b8 | 0x2ae8a30, 0x2cb4240 |

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) leave the
version null. The path at 0x43cd88 has three R_X86_64_RELATIVE references.
The 224:13 record at 0x64c7ed8 feeds the invalid-length path at 0x5d020c3
in [previously compared URL code](../RE-002-node115-url-text-link/README.md).
The other two are distinct 361:10 records reached by RIP-relative LEAs at
0x1709583 and 0x2740183. Both pair a 41-byte Serializer finished message
with the same second failure location, z_vendor/url/src/lib.rs 3168:32.
That agrees with URL 2.5.4 UrlQuery::as_mut_string unwrapping its URL.

The verifier reads both FDEs directly using their zR CIE and signed PC-relative
encoding. Each body has 78 reachable instructions with the two Option failure
calls treated as diverging. Incoming calls are decoded linearly from the
listed caller starts in work/index/node-115-fde.tsv (see offline.log).
This establishes static edges only. No exhaustive caller claim.

## Interpretation and comparison

Likely Serializer<UrlQuery>::append_pair specializations. At +0x18 the
outer discriminant is checked, then the pointer at self+24. The string length
at pointer+16 must exceed self+32 to emit '&'. Name and value go through
0x1770ca0 on either side of '='. Both growth branches call 0x1770f30.
The Rust probe models the URL by its string at offset zero and retains
optional fragment storage. Its finish method is unused and does not model URL
finalization. The pinned URL archive is a coordinate check only.

The verifier appends the probe to each unmodified MIT/Apache-2.0 public
form source in scratch. Both releases emit identical pair text and relocation
roles. The 1.2.1 wide-pointer warning is preserved. A separate exploratory
library build produced a 108-byte wrapper calling an out-of-line append_pair.
The single-unit binary object permits inlining. Neither configuration proves
historical build flags. Exact Cargo lock, fork status, private caller types,
decode behavior and historical percent-encoding version remain open.

Per window 263 bytes compare directly. Nine four-byte object relocations
bind the other 36 using fixed #115 addresses and S + A - P with A = -4.
The log lists offsets and bindings in order (two encoder calls, message,
form location, expect slot, URL location, unwrap slot, two reserve calls).
No mask or copied target bytes. Equality across 598 bytes is conditional
on these placements. Data and panic slots are checked in the ELF, without
rebuilding their contents or proving panic and reserve implementations.
The encoder hash agrees with node115-rust-tls-rt-vendored-crates-1770ca0
labelled 1.2.1. Our encoder is 534 bytes versus 528 there, excluding direct
equality in this build. Neither that helper nor the URL window is claimed.
The caller match cannot distinguish 1.2.1 from 1.2.2.

## Replay

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.32, rustc
1.95.0 (59807616e, LLVM 22.1.2). Serial rustc calls are in verify.py.
Populate the cache once if needed. Full archive pins are checked before use.

```sh
mkdir -p work/form
for spec in percent-encoding-2.3.2 url-2.5.4 form_urlencoded-1.2.1 form_urlencoded-1.2.2; do
  curl -fsSL "https://static.crates.io/crates/${spec%-*}/$spec.crate" -o "work/form/$spec.crate"
done
```

From the repository root, offline including four negative tests that flip
the separator immediate and first call displacement in each target copy.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-form-urlencoded-proof
python3 "$p/verify.py" work/form >work/form/replay.log 2>&1
diff -u "$p/offline.log" work/form/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
