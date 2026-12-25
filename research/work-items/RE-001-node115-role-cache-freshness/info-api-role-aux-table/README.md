# RE-012 #3921 Info API role table ownership on unwind

Component info-api. Linux x86-64 node #115 only. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5aa3da788308beb754f376f6f5371a654f6a6fb. MIT projection.
Rust sysroot and locked dependencies retain their own licenses.

## Reproduce

From repository root with Python 3.12.3, GNU binutils 2.42, rustc
1.95.0 and locked offline dependencies. Reuse both teardown builds
or build them as below. No captured execution.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-role-cache-freshness
for i in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$i; done
bash "$d/info-api-role-aux-box/check.sh" work/midec25{1,2} | cmp - "$d/info-api-role-aux-box/offline.log"
q=$d/info-api-role-aux-table
python3 -B "$q/check.py" work/midec25{1,2} | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: base make doctor and make verify passed. Base make
catalogue-check reported stale research/catalogue/components.json.
Both sibling aux-buffers and aux-box logs reproduced exactly.
Runtime logs: offline.log contains ELF VAs, FDEs, raw bodies, symbols,
RELA, placed bodies, tool versions and negative controls. Text file
offsets subtract 4096. Exception sections use identity mapping.
Proof of change: aux-box stopped at the row and table calls. Two
complete FDEs now compare together, including the compiler's direct
reference from table iteration to the reconstructed row destructor.

## Implementation and comparison

owner.rs extends the sibling aux.rs projection before its export.
The projected key occupies 24 bytes and value 608. The std map scans
16 high bits per group and consumes low live lanes first. For lane i
the value starts at controls minus 632*i minus 608, advancing backward
10112 bytes per group. Zero mask returns immediately. Zero live count
with nonzero mask still reaches allocation cleanup. The release size
is round_up_16(632*(mask+1)) plus mask+17 for valid layouts.

ELF VA 0x4ecfce0..0x4ecfdc0 matches 216/224 raw and 224/224 placed.
0x4e511c0..0x4e5127c matches 156/188 raw and 188/188 placed. No
masks. Apply S+A-P to two and eight RELA fields respectively. CFA
instructions match excluding nops and displayed PCs. No table LSDA.
All 32 row LSDA bytes match at 0x37e71c. The two optional fields
have the same offsets as aux-buffers but a distinct callee 0x4e50d90.
The first failure still drops the second if present. Nested failure
uses the cleanup panic slot. A shifted key width and standalone
hashbrown 0.16.1 each yield a different 224-byte body. The latter
hoists the control pointer load. Each single-byte low-bit flip fails.

## Results and limitations

The caller LSDA replay routes 0x5a3a046 failure to 0x5a3a131,
then boxed cleanup and resume, skipping the storage call at 0x5a3a08a.
The row receives only a value pointer. Its observed cleanup has no
table release. The separate table entry called at 0x5a3a12a on prior
field failure tail-releases storage after traversal. A row failure
there escapes to caller double-panic handling. No assertion about
hidden effects of opaque child code or external reclamation.

Controller candidates for shared std map and row drop glue. No gate.
Original key, padding, child types, CIE identity, linked image and
allocator internals remain open. Next compare 0x4e50d90 and its
unwind-only nested destructor.
