# RE-002 · Integer map-entry serializers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Replay 34 [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
SerializeMap::serialize_entry compiler bodies and relocation geometries.
The [windows](windows.json) retain their B IDs and the original
symbols for all eleven compiler sections. Multiple aliases remain.
No concrete payload type, field schema or original generic symbol
assignment follows from these matches.

## Disjoint evidence

* Recheck six [string writers](../RE-002-node115-json-string-writers-link/),
  four [key writers and four element writers](../RE-002-node115-json-compound-writers-link/).
  Check the key adapter candidate at 0x1742e90 by its nine direct
  reserve calls and panic sequence. Include the independent panic
  sequences at 0x2ebb830 and 0x4777cc0. The applicable key writer is
  within one MiB and string writer within 256 KiB. Verify all 34
  starts by separate callers.
* Use the reserve and panic sequence to bind the message, panic
  slot and line 641 of ser.rs. Check the adjacent line 664 and
  the line 524 record 96 bytes after line 641 as needed. For
  lines 1979 and 1989 verify the nearest preceding record with
  the same path and matching line and column values. Verify
  [external slots](../RE-002-node115-thinlto-external-slots-link/)
  for memcpy and overflow handlers.
* Two bodies reference the 200-byte table of digit pairs twice.
  Check that the compiler section exactly follows the message
  in the target. Neither body has an unresolved payload call.
* Scan 379 separate FDEs of 321, 322 and 366 bytes for three
  references to the same digit table and a path record ending
  in /itoa/src/lib.rs. Keep 26 candidates. For 31 bodies link
  each one into the entire compiler body. In the 830-byte
  body use the same candidate for both calls. For the 700-byte
  body compare all four verified 521-byte element writers.

## Selection and controls

Freeze all pools before any measured code comparison. Whole-body
selection resolves 32 payload choices. Six select 321-byte writers,
21 select 322-byte writers and four select 366-byte writers.
The other choice is an element writer. The compiler may specify
u64 where another integer writer gives identical caller code.
Keep both the compiler symbols and actual writer VAs. Two writer
witnesses 0x25fba40 and 0x46ef580 retain their RE-008 IDs and
receive no additional credit. No other witness receives credit.

In the [comparison](linked-comparison.json), each byte of
`mismatches_hex` gives the number of unequal bytes for the
corresponding candidate in the sorted pool. The two fixed cases
each have one comparison. The 778 losing choices differ on
2,888 bytes.

Compiler bodies match on 12,093 bytes. Resolving 186 PLT32,
76 PC32 and 72 GOTPCREL fields yields **13,279 of 13,279**
with no masks. CIE and FDE checks pass. No LSDA is attached.
Shifting each binding by eight gives 351 differences. The
5,972 alternate single bindings fail with 21,418 differences.
Each shifted start and single-byte compiler perturbation fails
comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-entry-integers-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
