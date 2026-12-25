# RE-009 · #3910 · Lower checkpoint selector’s String cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node and probes were read as data. None ran.

## Result

For the full 3,467-byte caller at `0x25d3f20`, the unchanged
[Storage classifier](../RE-009-i3910-storage-reference-check/) accepts
**87 of 102** reference fields. All 84 accepted fields of
[save-reference](../RE-009-i3910-save-reference/context.json) stay accepted.
The three `callees` fields at `+0x14b`, `+0x73b` and `+0x8e4` become `code`.
Fifteen writable `cell` references stay outside that count.

| Observation | Result |
| --- | ---: |
| Raw bytes equal in the unlinked compiler object | 3,069 / 3,467 |
| Raw bytes equal in the first linked PIE | 3,085 / 3,467 |
| Bytes outside the 102 four-byte RELAs | 3,059 / 3,059 |
| Equal reference classes | 43 code, 13 data, 24 symbol, 7 location |
| LSDA call sites | 32 |

[evidence.py](evidence.py) discards the classifier’s copy of the caller
with captured displacements overlaid. It checks [records.json](records.json)
against the real linked caller, the emitted object and all relocation kinds,
the prior independent [home placement](../RE-009-i3910-home-placement/)
and #115. The selector's CIE, personality, CFA program, LSDA and type list
agree. The two offline builds use different output directories. The
normalized records agree even though PIE hashes and addresses can change.

## What distinguishes this link

The same scanner fixture, dependency versions and diagnostic coordinates
are used as in save-reference. The application crate has eight codegen units.
[retain.py](retain.py) only takes the addresses of standard-library
`BTreeSet` iterator `next` functions for `u64` and `String` in `main`.
The selector, BTree map cleanup, and Anyhow error paths are unchanged.
The extra instantiations control compiler partitioning. They do not identify
application types or the original compiler settings.

The four-unit baseline reaches a 90-byte inner cleanup. The eight-unit
probe without either extra iterator reached the 159-byte cleanup but lost
the four iterator references and their map destructor. Retaining only
the `u64` iterator recovered those five and lost two vector formatting
references at `+0x6c0` and `+0x6d1`. The reported link preserves both
205-byte formatting bodies. No fields are combined across links.

[helpers.json](helpers.json) retains the actual linked bytes and the
object relocation table for each helper below. Replay checks every stated
edge at both ends, including all repeated calls, and compares the entire
helper outside its own compiler relocations.

| Node entry | Inferred role | Bytes | RELAs | Required destinations |
| --- | --- | ---: | ---: | --- |
| `0x2a02000` | `anyhow::Error::msg(String)` | 110 | 4 | `+66` → `0x2a020b0` |
| `0x2a020b0` | Constructor | 167 | 6 | `+149` → `0x29e1900` |
| `0x29e1900` | String message cleanup | 159 | 8 | Matches the [String receiver](../RE-002-node115-hashbrown-anyhow-message-drops/) |
| `0x2472d50` | Map destructor | 196 | 3 | `+98` and `+135` → `0x24495b0` |
| `0x24495b0` | `dying_next` | 938 | 8 | Also reached directly at `+0x9be`, `+0xa0b`, `+0xae1` and `+0xb2a` |

The argument cache at `0x64f01c0` has the same 32 initial bytes and a
single initializer pointer. The linked initializer is 2,448 bytes, against
2,364 at `0x1568de0` and 2,122 in the earlier four-unit probe. Runtime
cache contents remain open. This evidence covers only the lower selector.
The upper selector, vector scanner, prune and height writer keep their prior
records. These comparisons give no new registry bytes, milestone credit,
runtime guarantee or claim of whole-node equivalence.

## Reproduction

Use the repository root, the captured #115 ELF, existing placement and
save-reference packets, Python 3.11+ and the repository comparison tools.
The saved replay checks current target bytes and calls, the earlier
placements and 16 corruption controls. Recomputing the classifier’s deep
search requires compiler objects from the fresh build.

```sh
p=research/work-items/RE-009-i3910-save-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/evidence.py"
```

The optional rebuild requires Linux x86-64, rustc 1.95.0, a C toolchain
and cached Cargo packages for the pinned scan lock. Start with both work
directories absent. [offline.log](offline.log) includes the compiler versions,
source hashes, warnings, static comparisons and negative controls.
The recorded builds reused the cached jemalloc static library with
SHA-256 `57270df0b2d6cc7a21134ed97127ab92fe71f09d1dabf9d64e40f3fa244c03c2`.
Checkout and Cargo cache prefixes were shortened in the log.

```sh
for key in a b
do
    nice -n 19 bash "$p/build.sh" "$key"
    nice -n 19 python3 -B "$p/evidence.py" --link "work/save-followup-$key"
done
```
