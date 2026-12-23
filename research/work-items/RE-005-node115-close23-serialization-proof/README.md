# RE-005 #3907 · Ordered u64 writer placement on node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8833ec0d4ced1464d27f3c704c078e0b3067a8c1`. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: Candidate for the coordinator to upgrade existing foundation/vendored-crates
window `node115-w2-thinlto-2935e30` at 0x2935e30..0x29360d8.
The registered RE-002 ThinLTO wave2 census record 343 and the MIT
[triple probe](../RE-005-ser-a-greeting-records/harness/probe.rs)
both left 28 bytes zero. The earlier greeting comparison checked where
calls went. This replay uses a disjoint caller to predict all seven
PLT32 fields and verifies GNU ld output against every byte of the FDE.
652/680 becomes 680/680, zero masks. The linked hex in offline.log has
SHA-256 `84d27502a1091c599719d2bb6c168d4447f8d6dc3a5d4c3040dc7c5f0573ba1e`.
No duplicate first-party window, registry edit or gate change.

Runtime logs: [offline.log](offline.log) contains the object and linked
hex, ELF offsets and addend, helper hash, caller sites and control results.

Test results: From repository root with the local FDE index, Python,
pyelftools, Capstone, GNU ld 2.42 and rustc 1.95.0, run

```sh
p=research/work-items/RE-005-node115-close23-serialization-proof
python3 -B "$p/verify.py" > work/close23-serialization.log
diff -u "$p/offline.log" work/close23-serialization.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The packet adds this explanation, verifier, log and relative manifest.
The verifier reads actual pcrel FDE starts, CIE links and lengths at
indexed offsets, checks instruction coverage and direct branch boundaries,
and rejects three post-digest mutations. One changes a triple call,
one changes the final reserve displacement and one changes the threshold
immediate at +14. The greeting parent's indirect jump at 0x2cd6e1e is
identified but its arms are outside the direct xref check.

## Placement and limits

* The triple's saved Rust object relocations name one ordered writer
  six times and one reserve symbol three times. The corresponding direct
  calls in the separate 597-byte triple agree within each group. This
  yields 0x2935e30 and 0x231e050 before reading the writer body. The
  triple and writer share the exact reserve symbol in the saved build.
  Reserve matches all 142 bytes of the linked RE-002 sort-reverse helper
  and directly calls 0x231dc90. The other two consumers contribute five
  and two sites, giving 13 direct calls across three counted callers.
* The verifier compiles the pinned Rust definitions without main or
  the global allocator as a library. Its ordered writer matches both
  prior unlinked excerpts exactly. The new object's seven relocations
  all name the local reserve section at offset zero. GNU ld places
  those sections at the peer addresses. Each field is also checked as
  S - 4 - P. No target bytes enter the link. Undefined symbols elsewhere
  are ignored for this section-only comparison. The temporary ELF is
  never executed. The local default-allocator reserve itself differs in
  size (127 vs 142). Only its entry placement is used. The helper check
  relies on the prior linked reconstruction. Original source identity,
  allocator build and transitive link equivalence remain unproved.
* Interpretation follows the Rust match and the prior ordered-varint
  emulation. Values through 250 use one byte. Larger values write
  marker 251, 252 or 253 then an ordered 2, 4 or 8 byte payload.
  Separate capacity paths for the single byte and the three marker
  and payload pairs account for the seven reserve calls.

## Scope and baseline

The mapped and codec-closure inventories share 142 serialization rows.
The scope reconciliation adds 50 coder-argument rows and excludes 41
library and 26 non-codec rows from the 209 mapped rows. The resulting
192 compared bodies (101,429 bytes) omit possible isolated and inlined
codecs. They cannot establish whole-module identity. The earlier whole
packet covers the 0x581d360 batch writer, a different function.

Joining call-target-closure/targets.tsv to the base byte-coverage.json
node115 windows on start and size leaves 58 of 62 relocation-only
destinations (17,465 bytes, 1,024 differing bytes). The four now raw
are 0x5aaa740, 0x5aaa810, 0x5aaab70 and 0x5aaac40. Applying only this
candidate would leave 57 (16,785 bytes, 996 differing bytes) in that
snapshot. Other pending proofs, register-indirect edges, complete data
and unwind attribution and whole-image placement need separate review.
The 3/4 serialization milestone stays unchanged.

make doctor passed. Boat's upstream update aborted with unrelated dirty
files. make verify passed artifact and import checks then failed on the
packet digest for tools/node115_lu_bintableinit_caller_6sites.py.
This is a checkout observation, not a clean-main result. Frozen metadata
for the original Cargo harness lacked cc 1.14.0. The standalone rustc
replay requires no dependency downloads. No shared files were repaired.
