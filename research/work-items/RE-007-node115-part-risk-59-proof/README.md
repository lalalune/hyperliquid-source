# RE-007 #3916 — risk visitor placement on Linux x86-64 #115

Tested parent `f7af0efa5b74dcab057d07570eaa72276c5af13e`.
Static input `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. The coordinator can consider the six existing
`RE-007-i3916-risk-serde-visitors-wave1` windows for placed comparisons.
The catalogue had 4,571 equal bytes and 128 unequal bytes, all relocation
fields. Here 32/32 fields are predicted from outside those instructions.
All 4,699 text bytes compare equal with zero masks. No new text extent.

| FDE start | Rust unit | bytes | raw differing | placed differing |
|---|---|---:|---:|---:|
| 0x3bde060 | outcome_visit_str_rmp | 666 | 4 | 0 |
| 0x3bde300 | outcome_visit_str_json | 666 | 4 | 0 |
| 0x3bde5a0 | spot_visit_bytes_rmp | 2106 | 4 | 0 |
| 0x3bdede0 | spot_visit_str_json | 618 | 56 | 0 |
| 0x3bdf050 | spot_visit_str_rmp | 618 | 56 | 0 |
| 0x5b09390 | log_data_expecting | 25 | 4 | 0 |

## Placement hypothesis and checks

* At 0x3bdd85f the neighboring dispatch compares ecx with 40 and branches
  above it. The subsequent lea at 0x3bdd864 addresses 0x7b31d4. Its 41
  four-byte slots end at 0x7b3278. Another dispatch at 0x3bdf2fc addresses
  0x7b3418. Assume consecutive tables in function order between these
  anchors. Rust emits 4, 4, 32, 32 and 32 PC32 cells. Their sizes exactly
  fill the gap. Every computed cell matches, and each dispatch destination
  and direct branch lands on a decoded instruction boundary. The tables
  already have data registrations. This checks the reverse link into text.
* The separate 0x22e2ab0 visitor has eleven RIP-relative pcmpeqb references.
  Index their 16-byte operands by content and require one address per Rust
  vector. No paired instruction offsets or previously placed copy records
  are inputs. The long Spot key occurs ten times and the LogData label twice
  in .rodata. Requiring immediate adjacency after `struct SpotClearinghouse`
  and `struct HumanReadableRepr` respectively selects unique occurrences.
  These are observed layout constraints, not a general linker rule.
* The object's two GOTPCREL calls name bcmp. The unique ELF GLOB_DAT for
  that import selects 0x64df9f8. PC32 and GOTPCREL fields compare separately
  as symbol or slot address plus RELA addend minus field address. The
  verifier never rewrites code. LogData ends in an indirect formatter jump
  through a loaded method pointer. No concrete runtime implementation is claimed.
* Independently locate each FDE via .eh_frame_hdr and the shared CIE via
  its frame pointer. Compare the 24-byte object CIE and all 136 FDE bytes,
  computing the CIE back-distance and initial PC32 at each record address.
  This includes the two longer saved-register programs. The log contains
  object hex, relocation records, target xrefs and four rejected single-bit
  mutations of actual input slices (last byte-visitor switch cell, saved
  register offset and both bcmp displacements).

## Replay from root

```sh
p=research/work-items/RE-007-node115-part-risk-59-proof
mkdir -p work
python3 "$p/verify.py" >work/replay59
cmp "$p/offline.log" work/replay59
CARGO_TARGET_DIR=work/r59 cargo +1.95.0 test --release --offline --locked -j2 --manifest-path src/node115-risk-serde-visitors/Cargo.toml -- --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python uses pyelftools and Capstone 5.0.7. The verifier builds the locked
release object with two jobs in a fresh temporary directory. Two runs
agreed. All three Rust tests passed (see rust.log). `make doctor` passed.
`make verify` failed in verify_packets on a pre-existing digest mismatch for
`../../../tools/node115_lu_bintableinit_caller_6sites.py`, also observed
before packet creation. No shared repair or gate changes.

The crate uses std only. JSON and RMP errors model ABI layout. The
catalogue associates LogData with alloy_primitives, which the crate does
not link. This proves conditional placement at known addresses, without
proving original source types, full caller deserialization, dependency
identity, global link order or whole-node equivalence. A next check would
trace the caller's use of the Ignore discriminant. No node execution.
