# RE-012 #3921 Info API role cache auxiliary buffers

Linux x86-64 node #115 only. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component info-api, base d1dbdcd9904fe9ed9bf99d8c71de1db9e3d275c4.
Independent MIT layout projection. Existing dependencies retain their licenses.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, binutils 2.42 and
Rust 1.95.0 with the offline locked teardown harness dependencies.
Only compile and inspect objects. No target execution.

```sh
d=research/work-items/RE-001-node115-role-cache-freshness
for n in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$n; done
q=$d/info-api-role-aux-buffers
python3 "$q/compare.py" work/midec251 work/midec252 | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Runtime logs: offline.log contains full target, raw and placed bytes,
FDEs, CFI, LSDA, references, lock digest, build and corruption results.
Test results: both independent -O one-CGU objects agree. Base make doctor
and make verify passed. make catalogue-check found stale
research/catalogue/components.json. Prior row-drop, row-scan and
shared-drop replays passed.
Proof of change: shared-drop treated both auxiliary calls as events.
The normal and exceptional pairs at ELF VAs 0x5a8bf49 and 0x5a8c07e
pass owner +0x168 then +0x410 to 0x5a39fb0. That body first passes
field +0x18 to the complete 0x5a50170..0x5a5022c FDE. Text file
offsets subtract 4096. Unwind section offsets equal VAs.

## Implementation and comparison

aux.rs uses three Vec fields at +0x28, +0x40 and +0x60. The inferred
capacities drive releases at widths 1, 8 and 8. Two optional children
use the high-bit-only absent value at +0x98 and +0x148. Rust generates
the second drop on both normal and first-child unwind paths.
The first check uses overflow of zero minus the tag. The second uses
equality. Element types and intervening fields remain unidentified.

One normalized-only body, 161/188 raw, 188/188 placed. No masks.
Apply S+A-P to all eight compiler RELA fields. Three disposal references
bind to the observed common child FDE, three to the sdallocx slot,
one to the unwind PLT and one to the inferred cleanup panic slot.
The log includes both GOT destinations and the PLT jump relocation.
The complete 32-byte object exception table matches at 0x3e6cf4.
Decoded CFA instructions agree excluding nops and absolute PC display.
The comparator rejects a narrower third buffer, each shifted reference
and one changed bit at each byte position.

## Results and limitations

The child call is an opaque ABI boundary. The local adapter supplies
the call shape only. No child implementation, original type names,
allocator internals, CIE identity or full linked image claimed.
Controller candidate for shared drop glue with projected layout only.
No registry edit or gate requested. Next compare the boxed payload
cleanup reached on failure of the auxiliary routine.
