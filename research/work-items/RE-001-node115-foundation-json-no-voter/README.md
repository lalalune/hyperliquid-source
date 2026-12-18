# RE-001 #3906 · Empty voter key and the 12-byte value path

Foundation. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree ac908aa9d3e83fbe34f5bd79c3866ecd06d0e998 plus this lane's
foundation-json-nested and foundation-json-time probes. Static only.

## Evidence

The foundation-owner-evidence functions.tsv row gives a map reader with
the duplicate-key diagnostic. Does the uninhabited-key visitor still use
the same value layout as the other empty-key visitor?

* ELF VA [0x3755170, 0x375526d) is one complete 253-byte .eh_frame extent.
  At 0x40b2914 the reader containing vks and hvs calls 0x3ca7450, which
  calls this visitor at 0x3ca7682. The two name references resolve to
  0x7c4cc6 and 0x7c4cc9. See offline.log for the decoded direct edges.
* At +0x1b the visitor calls 0x3f479f0. At +0x20 the bytes
  `80 3c 24 00 74 07` test the first tag against zero. A nonzero tag
  forwards the error payload. The following test at +0x2d selects
  the empty path or the enum reader at 0x430a870. That call also
  feeds the error path. No value read or successful pair push survives.
* On the empty path the dangling pointer is 4 and the shrink helper
  is 0x456af10. Unwind cleanup at +0xe5 shifts the capacity by two
  and adds twice the result, giving 12 bytes per row. The existing
  0x3752080 control uses 8, 0x456b8d0 and 72 bytes per row instead.
  The difference survives removal of the relocation operands.

## Implementation and comparison

The Rust harness instantiates the MIT state_map crate from
RE-001-node115-foundation-l1-map-serde-visitors with a zero-variant
NoVoter and chrono 0.4.38 NaiveDateTime. The second instance uses nine
u64s as a 72-byte layout control. The enclosing records request vks
and hvs through serde_json::from_str. The choice of a timestamp is
an inference from size, alignment and the enclosing vote record.
Uninhabited keys prevent direct identification of the value decoder.
Neither the enclosing record nor its vks key model is claimed.

The earlier SmallMap probe in foundation-json-nested produces the same
length with `80 3c 24 01 75 07` at +0x20. It differs at offsets 35
and 36. The new build changes both the map implementation and the
instantiation context. The comparison does not isolate a single cause.
Two fresh builds agree on the compiled visitor bytes and comparison
record. Of one selected visitor, zero match raw, one qualifies and
zero remain unmatched. 229/253 bytes agree raw and 225/225 outside
seven four-byte relocation fields. Only 0x3755170 is registered.

census.json records every raw difference, ELF relocation kind, offset,
addend, source symbol and resolved destination. All addends are -4.
The data operand names duplicate key and GOT slot 0x64df4a0 resolves
to 0x635de30. The PLT import is _Unwind_Resume. The two FDE and CIE
comparisons exclude the CIE pointer, initial PC, personality and LSDA
references, checked separately. The exception table bytes agree.
The replay rejects the earlier tag test, shifted start, opposite
stride, an opcode flip and seven individually corrupted displacements.
bodies.bin contains the selected compiled STT_FUNC alone.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3 with assertions, Capstone 5.0.7, pyelftools 0.33 and
c++filt 2.42. Cargo.lock and build.sh pin offline sources, ThinLTO,
16 codegen units, opt-level 3, overflow checks, v0 and saved objects.
Use fresh output directories. No built probe or capture is run.

```sh
p=research/work-items/RE-001-node115-foundation-json-no-voter
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
bash research/work-items/RE-001-node115-foundation-json-nested/build.sh work/prior12
for i in 1 2; do bash "$p/build.sh" "work/nv-packet12-$i"; done
python3 -B "$p/replay.py" work/nv-packet12-1 work/nv-packet12-2 --prior work/prior12 >work/nvreplay12.log
cmp "$p/offline.log" work/nvreplay12.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

The first replay added --write. Registration adds --register to
the census invocation followed by make catalogue.

## Results and limitations

Unregistered helper comparisons match outside relocations for the
355-byte key test, 362-byte shrink and 123-byte custom error.
The enum reader measures 285 versus 292 bytes. Final placement,
full helper and data identity, vtables, runtime behavior and the
component denominator stay open. No gate change. Next compare
the enum reader's error cleanup with the call at 0x430a981.
