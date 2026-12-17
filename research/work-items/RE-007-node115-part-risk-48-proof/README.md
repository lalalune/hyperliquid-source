# RE-007 #3916 · Which users skip the entry amount in the #115 notional readers?

Risk, part-risk-48. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested against base `e32cc41f1576485e55ccdba707da6d3eed46713e`.
Static offline comparison only. The only executable run by the comparison
after building is the Rust test driver.

## Observations

The reserve reader at 0x447c3b0 gates the entry path on mode 4. At
0x447c453 it calls through GOT 0x64e5ae8. AL nonzero branches to
0x447c4af, zeroing the amount before the floating-point calculation.
Otherwise 0x47171f0 looks up the entry and a hit supplies the word at
+0x48. The free reader has two calls through the same slot. Nonzero
branches to zero at 0x446bf12 from 0x446be65 or falls through to zero
from 0x446bf0c after the first subtraction overflow path. The plain net
reader has no such call. The three call relocations in the new build select
that same slot, whose ELF RELATIVE addend is 0x421a520.

The 347-byte callee compares eight 20-byte keys. Each MOVD zero-extends
the final four bytes into a vector. All twelve padding bytes in each
corresponding constant are zero. PCMPEQB on that vector and the 16-byte
prefix, PAND and PMOVMSKB require all 16 mask bits for equality. Seven
early branches share the final RET with the last SETE. The operands
identify indices 0,2,3,6,1,4,5,7 in the shared nonce table. The other
eleven users in that table do not qualify. No business purpose or
relationship between nonce limits and balances is inferred.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, rustc 1.95.0, commands below. Five existing
  tests passed. The base stub accepted 0/8 target keys. The replacement
  accepted 8/8 and rejected 1,280 single-bit neighbors and 11 other keys.
- Proof of change: `src/node115-risk-ntl-value-readers/opaque/resolved.rs`
  reuses the MIT l1-shared table and exports the predicate to unchanged
  main.rs via rustc --extern opaque. The prior packet hashes the original
  Cargo files and placeholder source, so the default Cargo build still
  uses the stub. The replay builds the alternate boundary crate and all
  three readers, using the prior verifier's FDE parser, compiler flags,
  object reader and byte comparator. No registry edit.
- Runtime logs: [offline.txt](offline.txt) contains target call sites,
  branch disassembly, constant addresses, comparisons and the rejected
  one-bit corruption of the first compiled suffix. Reproduction from root
  uses installed Python capstone and pyelftools, Cargo offline with two
  jobs, and the existing locked l1-shared path dependencies.

```sh
P=research/work-items/RE-007-node115-part-risk-48-proof
mkdir -p work
make doctor
make verify
python3 -m pytest -q tests/test_risk_ntl_value_readers_115.py
python3 "$P/compare.py" >work/risk48-replay.txt
diff -u "$P/offline.txt" work/risk48-replay.txt
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Scope and registration

The comparator reads actual .eh_frame extents via .eh_frame_hdr, checks
full decode and local jump destinations, and masks only four-byte ELF
relocation fields. The predicate matches 283/347 raw bytes, with 16 PC32
fields and all 256 bytes of referenced constants checked separately.
The three readers reproduce the prior object bodies (1039/1280 raw,
63 PC32/PLT32/GOTPCREL fields, zero differences outside those fields).
No raw-equal FDE. Other reader relocations have no new referent proof.

Coordinator candidate **0x447c3b0..0x447c612** (610 bytes, 495 raw, 30
fields) is absent by numeric start in the base byte catalogue. Use the
existing RE-007-node115-risk-ntl-value-readers bodies.bin and records.json
for that window. The predicate and other two readers are already covered.
No additional coverage claimed here. Both map lookups remain placeholders
in main.rs, as do the reporter and summary in opaque/lib.rs. The map hit
and resulting balance were not exercised end to end. Mode meaning,
notional scale and full risk acceptance remain open.
