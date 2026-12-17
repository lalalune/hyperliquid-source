# RE-002 #3929 — idna_adapter inside #115 UTS 46 callers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512`. Scope is the eight checked
joining and bidi mask uses. All addresses below are ELF VAs.

## Observations

The idna_adapter entries in RE-002-node115-vendor-inventory/inventory.json
and RE-002-build-provenance/provenance-115.json have null version_in_path.
The former lists src/lib.rs. Two R_X86_64_RELATIVE records point to that
same 61-byte z_vendor path at 0x4490c6. The trailing u32 pairs are (33,5)
and (50,5). Neither file identifies a lock. The compiler used for the
probe agrees with the provenance rustc 1.95.0 lead.

Using work/index/node-115-fde.tsv as leads, verify.py reads the actual
.eh_frame records (these CIEs use PC-relative signed four-byte starts),
decodes each entire range and checks local branches. See offline.log for
the individual edges, masks, body digests and relocation destinations.

* In [0x2e9eaf0,0x2e9ef78) two unsigned >31 branches converge on
  0x2e9ef5e, loading the line 33 record. On the other edge EAX becomes
  1 << CL. For ECX unequal to 5 the two tests use 0xc and 0x14.
* In [0x2e9ef80,0x2ea198f) six unsigned >31 or >=32 branches reach six
  separate loads of the line 50 record. The other edges use BT with
  the six bidi masks in source.log. The RTL mask is loaded earlier at
  0x2ea0f37 into R13D, preserved across calls under SysV. This association
  uses local disassembly, without a global register liveness proof.
  This same FDE calls the first at 0x2e9f4d1 and 0x2ea05be. Two additional
  branches reach idna/src/uts46.rs locations 1122 and 1112, column 21.
* All seven cold loads feed calls through 0x64df840 to 0x1681e00. Its
  71-byte message contains both left and right shift overflow strings.
  The checked left shift interpretation also uses the hot instructions
  and source expressions.
* Replaying RE-002-node115-vendor-overflow-census/bodies.bin for the
  catalogued idna 1.0.3 check_label gives 1134/1160 raw and 1128/1128
  outside the eight four-byte object fields (types 4 PLT32, 9 GOTPCREL,
  2 PC32). No additional normalization. The log follows each field to
  the node operand and, where applicable, its relative relocation.
  In particular offsets 1137 and 1143 select the joining location and
  shared overflow helper. Target addresses alone cannot establish
  source symbol equivalence for the calls or ICU data.

## Source comparison and limits

source.py verifies archive hashes before extracting public constants
into a temporary no_std probe. It compiles the 1.2.0 functions and mask
expressions with the corresponding ICU 1.5.1 property numbers and reads
the eight u32 values from the relocatable object. No captured or compiled
code is run. The two coordinates agree only for 1.2.0 among the three
tested releases. The 1.2.1 and 1.2.2 shifts are respectively one and two
lines earlier. The idna 1.0.3 caller lines independently agree with the
increments and the joining, first, last, middle and RTL uses.

This supports a 1.2.0-compatible inline implementation and a likely
process_innermost caller. Local patches, other compatible versions, ICU
data, feature choices, exact Cargo graph and release flags remain open.
There is no evidence here for a distinct private fork. Probe inputs are
comparison pins only. No full crate or second FDE byte match, standalone
adapter window, new registerable bytes, gate change or runtime claim.

## Evidence

Linux x86_64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32.
Run from repository root. The default replay uses the recorded probe
output. The two negative controls mutate the branch displacement and a
mask immediate in memory after digest verification. An initial mutation
of the opcode prefix broke decoding, so the retained branch test changes
only the destination.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-idna-adapter-proof
mkdir -p work/ia
make doctor >work/ia/doctor 2>&1
make verify >work/ia/verify 2>&1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/ia/replay
diff -u "$p/offline.log" work/ia/replay
```

To reproduce source.log, supply these public archives in work/ia.
Only the fetch loop requires network. No Cargo resolution or build scripts.

```sh
for nv in idna_adapter-1.2.0 idna_adapter-1.2.1 idna_adapter-1.2.2 icu_properties-1.5.1 idna-1.0.3; do
  curl -fsS "https://static.crates.io/crates/${nv%-*}/$nv.crate" -o "work/ia/$nv.crate"
done
python3 "$p/source.py" work/ia >work/ia/probe
diff -u "$p/source.log" work/ia/probe
```
