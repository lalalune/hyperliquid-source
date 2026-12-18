# RE-006 #3915 • Where do the upper Book writers send each field?

Orderbook, static Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e10c6b58c6. The [Wave 3 Rust harness](../RE-006-node115-orderbook-fde-wave3/harness/)
and its lockfile supply the implementation, including SlabWire. Slab baselines are
the [Wave 2 records](../RE-006-node115-orderbook-fde-wave2/). The [Entry and Levels packet](../RE-006-i3915-entry-levels-link/)
supplies six placed endpoints. The [TWAP verifier](../RE-006-i3915-twap-link/verify.py)
supplies the ELF and unwind readers. All three are repository MIT work.

## Observed paths

Each row follows direct calls from a 935-byte FDE into one Book serializer.
At offsets 0xef, 0x129 and 0x22d the caller uses the borrowed form. At
0x25b the same caller uses the owned form. The Levels and Entry columns
show destinations reached through separate intermediate functions.
The last column follows the user_states field to its collector.

| Caller | Book | Levels | Entry | Field → collector |
|---|---|---|---|---|
| 0x52f2950 | 0x5914e80 | 0x5915330 | 0x591df70 | 0x59d88a0 → 0x529c7b0 |
| 0x52f2950 | 0x5914390 | 0x59154f0 | 0x591df70 | 0x59d9420 → 0x52de6d0 |
| 0x52f6b40 | 0x5913e10 | 0x5915b40 | 0x591dd40 | 0x59d9190 → 0x52c0370 |
| 0x52f6b40 | 0x5914a90 | 0x5915100 | 0x591dd40 | 0x59d84f0 → 0x52c8c80 |

The two collector pairs converge on 0x5313c00 and 0x5318950 respectively.
The order ID collectors share 0x5314220. The client ID tracker paths
share 0x5319f70. For both callers, last_trade_px and total_sz use the
same borrowed pair (0x59d8f50, 0x59d95c0) and owned pair (0x59d8160,
0x59d8dc0). The two 145-byte borrowed writers differ even before
placement. In particular the field lengths are 13 and 8. The object
pools total_sz with ProbeU64 and the node pools it with PerpCoin.
Only the referenced eight bytes agree there.

[offline.log](offline.log) records half-open extents, intermediate
VAs and lengths, unplaced and placed body hashes, each object RELA
(hex offset / decimal type / role / VA), decimal mismatch positions and
the entire placed unwind records. Relocation types 2 and 4 are signed
32-bit S+A-P at the compiled operand with A=-4. The compiled literal
or function symbol selects the role. No target displacement is copied
into the candidate. The helper searches use lengths, call graph filters
and literal contexts discovered on this binary. This is conditional
placement against known targets, including selection by comparison.
Each Book tries eight combinations of SideMap, BookOrders and user
field. Each user field tries two collectors. Each of the four slab writers
tries two sequence collectors, identified by calls to the placed Entry
writers. The replay follows the chosen wrappers through the rebuilt
slab at 0x591d840 or 0x591d300 for the first caller and 0x591d180 or
0x591d5a0 for the second. The borrowed slab keys e, l and n start at
0x937e7a, 0x937e7b and 0x937e7c. Only one assignment per
body fits. The matched ownership pairs are an inference from these
paths. No market identity follows from address order.

## Comparison and controls

Two rustc 1.95.0 builds yield ten distinct matching object sections
for sixteen disjoint FDEs. The original candidate bytes and relocation
shapes are checked against Waves 2 and 3. Equality rises from 7,024/7,587
to 7,587/7,587 after 152 RELAs, without masking. The sixteen FDEs match
all 1,016 bytes after placing the CIE distance and PC. The shared 24-byte
zR CIE matches once. No LSDA. The registry preserves each prior row
and replaces the candidate for the same ID. No new window count.

Besides the 36 failed assignments, 284 controls reject individual
operand mutations, truncated and altered code, dropped RELAs, bad
addends, swapped price and size, and changes to CIE distance, PC,
range or CFI. No other helper, data or vtable credit. The harness
uses opaque payloads and a probe iterator. It supports the outer call
shapes only. The independent linked RMP witnesses establish the
selected body bytes without proving a unique dependency revision.
Whole-ELF identity stays open. Next check the two user state writer paths
through 0x59176b0 and 0x5916b60.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and Capstone 5.0.7. The script runs cargo +1.95.0 build -j4
--release --locked --offline twice with save-temps, opt-level 3,
overflow checks and ThinLTO. Neither the captured node nor the probe
is executed. Add --register to the script for byte_windows_io
replacement and run make catalogue before catalogue-check.

```sh
d=research/work-items/RE-006-i3915-book-link
python3 "$d/book.py" >work/book.log
diff -u "$d/offline.log" work/book.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_orderbook_fde_wave3_115 tests.test_orderbook_fde_wave2_115
make verify catalogue-check
```
