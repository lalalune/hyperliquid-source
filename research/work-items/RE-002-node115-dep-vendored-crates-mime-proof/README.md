# RE-002 #3929 · MIME source locations at the #115 Axum boundary

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9ec5f780ecdb112366fdb99e1096568d990782c7`. Only this packet changes.

## Observations

The vendor inventory lists two unversioned mime files. Build provenance also
has a null version. The earlier RE-002-node115-mime-type-parser comparison
masks relocations for parse and lower_ascii_with_params and uses a 0.3.18
reference. The catalogue also labels params_from_str with 0.3.17. The seed
catalogue contains no inferred addresses. Starting from the FDE index, this
replay reads four actual PC-relative .eh_frame records, checks decoded extent
and internal direct branch boundaries, then follows three direct calls.

* Axum json_content_type calls parse at 0x1465577. The result buffer at
  rsp+0x70 is read immediately and tag 2 falls through to false at 0x1465587.
  Five location references in the caller correspond to the type_, subtype
  and suffix slices and two checked additions in the access.rs probe.
* parse calls params_from_str at 0x475839a and lower_ascii_with_params at
  0x4758414. Together these three bodies reference eleven parse.rs locations.
  Each log row gives the LEA, data.rel.ro slot, R_X86_64_RELATIVE addend
  and decoded file, line and column. Only the path prefix before /z_vendor
  is ignored on the target. No instruction bytes are masked or credited.
* The target set intersects compiler-emitted locations in 16/16 cases for
  0.3.17 with overflow checks, 10/16 without, and 0/16 for checked 0.3.18.
  Object locations use R_X86_64_64 symbol values plus addends. Counts are
  target containment, allowing extra records from unused source functions.
  For example the UTF_8 value slice is 295:35 in the target and 0.3.17,
  versus 303:49 in 0.3.18 where the source adds an !is_quoted guard.
  A plain initial rustc 1.95.0 build of 0.3.17 failed on denied lifetime
  syntax warnings. Both releases use --cap-lints allow for the comparison.

## Inference and limits

Checked 0.3.17 is the stronger source candidate of these two for both files.
The earlier masked code matches remain compatible with this finding. Exact
Cargo lock, other releases, coordinate-preserving local edits, private
behavior, quoted-value runtime semantics and production flags remain open.
Function names use catalogue attribution. The verifier checks selected
edges and location data only. It leaves indirect helpers, other relocations,
exception paths and whole-body equality unresolved. No new byte window
or gate proposed. Coordinator candidate is the 0.3.17 source attribution.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. From repository
root put the two MIT OR Apache-2.0 archives in work/ as mime-0.3.17.crate
and mime-0.3.18.crate from https://static.crates.io/crates/mime/ or Cargo
cache. Pins in verify.py and offline.log are archive SHA-256 values.
The tested inputs used the public 0.3.17 archive and cached 0.3.18.
Only lib.rs and parse.rs are extracted. Rustc builds objects and an rlib
sequentially. No captured code executes.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-mime-proof
python3 -B "$P/verify.py" work >work/mime-replay.log
diff -u "$P/offline.log" work/mime-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.log records the three builds, four frames, call
targets and all sixteen locations. After digest validation the verifier
flips one bit in a copy of the caller displacement and separately in the
UTF_8 line field. Both must fail for their respective inner checks.
