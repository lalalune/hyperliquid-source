# RE-002 #3929 — ark-ff 0.5.0 iterator and caller provenance

Linux AMD64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9daf9eb398a6d9318f8320303a9c3658aa72ce79`. Addresses below are ELF
virtual addresses in hex. Can the six vendor coordinates distinguish the
inlined iterator from field conversion failures and identify native callers?

## Observations

RE-002-build-provenance records the first vendor marker at file offset
0x430422 and five occurrences. RE-002-node115-vendor-inventory records five
files and six coordinates within lines. The archive check additionally finds
the indexed expression at 32:18 and exactly five unwrap tokens at the other
positions. Seven R_X86_64_RELATIVE filename references in .data.rel.ro
preserve these six tuples. The two bits records share filename VA 430405.

The verifier checks the indexed PC-relative FDE headers against .eh_frame,
decodes each entire range with Capstone x86-64, enumerates RIP-relative
location LEAs there and follows their jumps to GOT calls. offline.log retains
body hashes, incoming branches, operand bytes, call paths and two loop listings.

| FDE start | Location LEA | Source | Call site |
|---|---|---|---|
|145df00|145e582|bits 32:18, length 2|145e58e|
|5beb600|5beb9c1|bits 32:18, length 4|5beb9d0|
|5be9a10|5bea569, 5bea57d, 5bea5bc|fp 505:52, fp 442:52, prime 83:75|5bea575 shared|
|5c22040|5c25e4c|cubic_extension 307:54|5c25e53|
|5c34250|5c34439|cyclotomic 100:32|5c34440|

Both bits sites pass the location in RDX and length in ESI through
64df620 → 1680cbf. The five others pass locations in RDI through
64df830 → 1680c10. The registered std-assert-link and sysroot-call-link
comparisons identify these destinations as panic_bounds_check and
unwrap_failed respectively. The four-word cold edge falls through after
5beb9b8. With the observed initial 256 and decrement, the unsigned comparison
against 258 always takes the back edge when reached under normal loop state.

## Source replay and interpretation

The reference sv2 manifest and lock in RE-002-node115-thinlto-std-vendor-census
pin ark-ff 0.5.0 to the same checksum as the inventory. The crates.io archive
reports algebra revision 7ad88c46e859a94ab8e0b19fd8a217c3dc472f1c, subdir ff.
bits.rs and LICENSE-MIT are unmodified archive files under its MIT option.
The standalone probe uses rustc +1.95.0 --edition=2021 -O with --emit=obj,link
and a path remap to the observed vendor directory. No Cargo resolution.
The deliberately remapped path carries no independent identity weight.
The dynamic-slice advance object emits a PC32 reference to a location with
matching length, line and column plus a GOTPCREL panic_bounds_check call.
An initial zero-addend assumption failed. The object uses R_X86_64_64 with
+0x44 into merged strings, now resolved before comparing the filename.
This 67-byte standalone routine differs in shape from both inline loops.

The prior ark-ec-link and ecdsa-link comparisons suggest BN254 subgroup
checking and G1 multiplication respectively, with multiple identical bodies.
In the first, 145dfdb skips high zero bits via BT until the first set bit.
In the second, 5beb98f combines the extracted bit with the started flag.
Both decrement first, select the word by shifting six and use the low six
bits as shift count. The Python transcriptions are bound to the two reviewed
byte ranges by SHA-256. Each trace character denotes a first helper call
(1458470 or 5c04400), with a one for a second call (1459cc0 or 5c04dd0).
Assume returning helpers obey the ABI. For the actual two-word constant at
453f20 this predicts 127 first and 70 second calls. The stack words at
RSP+70 in the other loop are symbolic inputs.

The compiled iterator agrees on the constant and 388 synthetic cases
(all single bits, zero and all ones at both widths). These are static model
comparisons, with no captured code execution. Redirecting the bounds GOT
entry to unwrap fails independently of the digest. Flipping the shift
immediate in a copy of 5beb97b and decoding it yields 256/258 disagreements.

## Replay

From repository root with work/index/node-115-fde.tsv present, run the
following. The first verification needs no network or archive. For the full
log use the pinned public build input, fetched once if absent.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-ark-ff-0-5-0-proof
make doctor
make verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
mkdir -p work/ark
curl -fsSL https://static.crates.io/crates/ark-ff/ark-ff-0.5.0.crate -o work/ark/ff.crate
python3 "$p/verify.py" work/ark/ff.crate >work/ark/replay
cmp "$p/offline.log" work/ark/replay
```

## Limits

No ark-ff fork appears in the inventory. Local edits, other versions with
identical iterator behavior, private callers, the original lock, features,
LTO and compiler flags remain open. The ELF comments match rustc 1.95.0
and LLD 22.1.2. This checks selected relocation chains only. No normalization
or new byte windows claimed. All five ranges already occur in the catalogue,
including revm-pairing-link and ark-bn254-link for the field routines.
Next compare alternate source revisions under the same caller build and
resolve the surrounding data dependencies before assigning exclusive identity.
