# RE-002 #3929 percent-encoding on node #115

## Question and result

Can the catalogue's 2.3.1 label be made unique, and where do the decoder
and encoder meet native callers? Tested against Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
on base `d3234f7d7819d7d40036faeca0779479bb05edbd`.

The vendor inventory records only src/lib.rs with no version. Build provenance
locates z_vendor/percent-encoding at 0x4416cb, 29 bytes into the path at
0x4416ae. The seed catalogue has no percent-encoding name hit. Byte coverage
already credits node115-thinlto-5bb6a60 and node115-thinlto-5bb6d70 as raw
matches. The target FDE sizes and both SHA-256 values in offline.log agree
with those entries. This comparison does not replay their original link.

The public 2.3.0 and 2.3.1 archives have **identical src/lib.rs**. Each
reproduces all four location records. Unmodified 2.3.2 moves all four lines
up by 115, retaining columns. All three reproduce the entire uppercase
768-byte table. The table alone cannot resolve the version. The independent
object build yields 792 and 233 bytes versus 779 and 227 in the ELF for
every release. These sizes rule out exact whole-body equality in this build.
No code bytes were masked or patched. The original Cargo lock, flags, LTO,
helper bindings and any local edits remain unknown. No private delta is
established. Keep 2.3.0 alongside 2.3.1 as a source candidate.

## Static observations

* The verifier reads the five selected .eh_frame PC-relative starts and
  extents directly using the FDE addresses from work/index/node-115-fde.tsv.
  Capstone consumes each interval and checks internal direct jump destinations
  against instruction starts. This is a local CFG check, without indirect
  branch recovery or a claim of exhaustive callers.
* Two external sites and one internal edge resolve through RIP-relative
  indirect calls and R_X86_64_RELATIVE slots. At 0x14663c4 the call reaches
  decode_utf8, which at 0x5bb6d8f calls the Cow byte conversion. In the
  0x5d0bf20 frame, empty input or a first byte other than '[' branches
  to 0x5d0bf98. Adding RSI to RDX forms the end pointer before the same
  conversion at 0x5d0bfa0. The '[' path checks the last byte against ']'
  separately. Bracket handling belongs to this caller.
* Three decoder LEAs bind through relocated file pointers to subtraction
  (412), slicing (413) and size_hint (390). The fourth, in the 0x5d05f20
  caller, follows the bounds branch at 0x5d0611c to 0x5d06194 and references
  split_at (276). These source names are inferred from the matching builds.
* At 0x5d060a0 the sign bit selects the escape path for high bytes.
  For ASCII the word index is byte >> 5 and BT selects the bit within the
  word from the mask at 0x4506b0. The escape path indexes 0x93fda3 by
  three times the byte and sets length three. This implies 166 escape
  selections over 256 byte values at this step, including ASCII 0–32,
  34, 60, 62, 96 and 127. Earlier caller filtering can restrict inputs.
  The mask is caller policy. No new standalone code window or gate is claimed.

## Offline replay

From the repository root with rustc +1.95.0 installed, Capstone 5 and
pyelftools 0.32, run

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-percent-encoding-proof
mkdir -p work
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py" >work/percent-replay.log
diff -u "$P/offline.log" work/percent-replay.log
```

The three unmodified crates.io archives are included under their upstream
MIT OR Apache-2.0 terms with both licenses inside. Each was obtained from
`https://static.crates.io/crates/percent-encoding/<archive filename>`.
verify.py pins archive SHA-256 values and prints embedded VCS revisions.
It compiles only the named Rust sources as objects with edition 2018,
-O, overflow checks, std and alloc, lint cap allow and source directory
remapping to reproduce the path. It checks the object location relocations,
file bytes and record payloads independently of the linked ELF pointers.
The negative control redirects the parsed 0x64ec198 RELA addend to the
other valid decoder and requires rejection after digest verification.
No captured program is executed.
