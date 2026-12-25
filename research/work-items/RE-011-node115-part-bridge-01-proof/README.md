# RE-011 #3917 · Bridge EventType JSON placement for node #115

Tested on f9da05f51bbdb6ffc24375b003743eac78660f8a, Linux x86-64.
All addresses are ELF VAs in artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. It adds a verifier, comparison and test logs,
this report and a checksum manifest.

## Evidence

Change types: non-ui

Test results: Six decoder tests and two JSON derive tests passed with
rustc 1.95.0 (59807616e), x86_64-unknown-linux-gnu. Capstone 5.0.7 and
pyelftools 0.32. make doctor passed. make verify authenticated #115 and
verified imports, then failed in verify_packets on the existing digest
mismatch for src/node115-agent-erase-state/nonce.rs. No suite or gate claim.

Proof of change: Candidate for replacement of the comparison for
`node115-i3917-bridge-event-json-291f360` in bridge. The existing unlinked
object matches 666/749. Applying the 21 ELF relocation expressions with
independently identified destinations gives 749/749 with zero masked bytes.
Placed SHA-256 is `506b5956705cae8503c818e57031143db837df4b90484c65baada76c62ea0f24`.
No new interval or switch-table credit. Registries remain unchanged.

Runtime logs: [offline.log](offline.log) contains the compiler hex, ELF
relocations, peer and caller disassembly, raw counts and controls.
[tests.log](tests.log) contains offline Rust results. Only reconstructed code ran.

From the checkout root with work/ available, replay with

```sh
p=research/work-items/RE-011-node115-part-bridge-01-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/bridge01-replay.log
diff -u "$p/offline.log" work/bridge01-replay.log
export CARGO_TARGET_DIR="$PWD/work/tests01" CARGO_BUILD_JOBS=2
for crate in src/node115-bridge-event-name-decoder research/work-items/RE-011-i3917-bridge-event-json; do
  echo "$crate"
  cargo +1.95.0 test --offline --locked -j2 --manifest-path "$crate/Cargo.toml"
done
```

The verifier runs cargo +1.95.0 rustc --release --offline --locked -j2
--bin eventbin -- -C save-temps in the existing JSON packet with v0 mangling
and its vendored serde_json path remapped to serde_json. The locked probe
uses Serde 1.0.229 and serde_json 1.0.152 with ThinLTO and overflow checks.
It reproduces event.o.bin. The assigned crate itself has no dependencies.
Its src/lib.rs models exact byte names, tags and tagged words and tests the
saved visitor outcomes. tests/adversarial_115.rs exercises truncation,
case, single-bit and invalid UTF-8 inputs. The derive is separate Rust code.

## Observations and placement method

The seed catalogue is empty. The authenticated unwind records agree with
work/index/node-115-fde.tsv for 0x291f360..0x291f64d (FDE 0x11595ec).
The enclosing 0x1ecde20 reader calls it at 0x1ece56f and 0x1ece7f2.
Linear decoding consumes each checked body and validates direct branch
boundaries. Two indirect jumps at 0x291f3f6 and 0x291f459 use seven arms each.

* The registered visitor 0x2864e60 loads 0x643e050 into r8. Its six
  RELATIVE pointers and lengths agree in order with the decoder's VARIANTS.
  Each compiled seed supplies a body size and a visit_str call relocation.
  Across all same-size FDEs exactly one per form calls that visitor there.
  Those calls at 0x1e20bf9 and 0x1dee11f identify the 291-byte quote and
  385-byte object seeds. Their 30 and 22 raw differences are confined to
  their own relocation fields. Seed placement remains incomplete.
* Two distinct enum readers at 0x2925130 and 0x2925500 have different
  variant seeds. Their common call order predicts peek_error, unit_variant,
  error, drop, resume and panic destinations. The verifier checks registered
  helper hashes and labels, RELATIVE GOT targets and the dynamic JUMP_SLOT
  symbol for _Unwind_Resume. Peer RIP references identify the two panic
  Locations. The compiler's relative filenames, lines and columns match
  target path suffixes and source coordinates. Full paths remain unproved.
* For table cell offset P the object supplies text symbol S and addend A.
  Searching aligned .rodata for the entire vector S+A-P relative to a
  candidate base produces one hit at 0x5fd528. The second base is 28 bytes
  later. All fourteen resolved arms land on instruction boundaries.
* The raw difference set lies inside 84 bytes of four-byte fields. The
  verifier serializes signed little-endian S+A-P using the selected function,
  PLT entry, GOT slot or data address and the field VA. All other bytes
  come from the compiler. No decoder operand supplies a destination.
  Substituting the object seed for the quote seed breaks offsets 128–130.
  Flipping bit zero of the first object cell breaks its arm boundary.

## Inference and limits

The peer roles are inferred from call order and helper evidence. Agreement
with all target bytes tests that assignment at the existing FDE address.
This does not recover original dependency revisions or a whole link layout.
The earlier slice-reader and alternate source-line failures remain documented
in RE-011-i3917-bridge-event-json. The next check is independent placement of
the quote seed's own data references. Exception metadata, error ownership,
payload processing and cross-chain behavior remain outside this proof.
