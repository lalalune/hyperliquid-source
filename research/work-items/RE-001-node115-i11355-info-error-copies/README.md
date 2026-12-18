# RE-001 #11355: four copies of the Info error cleanup

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scan and validation base: `25197b1045c91985da0fd948ab9a7e0a25d019f9`.
Static/offline analysis only; the target and rebuilt probes were not executed.

## Bounded selection and exclusions

This follow-up registers only four complete `.text` FDEs that are strict,
relocation-qualified copies of `node115-info-error-cleanup-29ef330`.
The registry-wide scan found 882 strict candidates (258,538 bytes), 1,217
candidates with differing callees/data (437,204 bytes), and 44 rejected
candidates (12,415 bytes), starting from 120,284 registry windows and 14,785
unregistered FDEs of at least 12 bytes.

Before selection, the scan excluded every aligned credited overlap and a
conservative snapshot of all 17 open PRs: 43,855 unique hexadecimal addresses
from added diff lines and 283 changed file paths. This rejects 820 credited
overlaps, one open-PR target address and 43 open-PR origin addresses. No selected
source file or origin occurs in an open PR. Eighteen strict candidates (18,197
bytes) remained; this packet selects four and leaves the other 14 uncredited.
The open PR numbers and head commits and exclusion-file hashes are pinned in
`strict.json` and `scan.json`.

`scan.json` preserves the scan totals, exclusion accounting and origins of all
unselected eligible candidates. Differing, rejected and unselected candidates
receive no registry windows or byte credit.

## Exact target results

Every range is a complete 388-byte FDE. Each copy has all 356 non-relocation
bytes equal to the original independently built body. Eight four-byte fields
(32 bytes) are decoded and resolved. Raw equality is reported separately.

| Target range | Target body SHA-256 | Raw equal | Outside fields |
|---|---|---:|---:|
| `0x2ab9db0..0x2ab9f34` | `a309f141dfb3a0311b1f5d395d772a0fdd257e2e1ba94f31018f96e36b4df68c` | 366/388 | 356/356 |
| `0x2dfd080..0x2dfd204` | `630bcde0e5488b9ad2bfd3036d68e4cfc97e8d28508aab2871dce1100933224d` | 366/388 | 356/356 |
| `0x5b20920..0x5b20aa4` | `2d2c423886f4b3e5de4d6220266258b3829a5bdbd708942f6fc827f98e9b228c` | 360/388 | 356/356 |
| `0x5bdd8a0..0x5bdda24` | `bbbcc385bce5db2b9ceebc1901bf52f74b4f501fccaa2f365b90a4a9abdf633b` | 360/388 | 356/356 |

Total: four windows, 1,552 bytes, 1,452 raw-equal bytes and zero raw-equal
windows. None reuses the origin, replaces an extent mismatch or overlaps an
existing aligned window.

All fields have width four and addend -4:

| Body offsets | Kind | Source referent | Copy referents |
|---|---|---|---|
| 21 | PC32 | data `0x600f64` | respectively `0x603c58`, `0x615d94`, `0x93da00`, `0x941c04` |
| 62, 174, 316, 376 | GOTPCREL | `0x64df4a0` | same allocator GOT slot |
| 76, 329 | PLT32 | call `0x29f1c10` | respectively `0x2abe8e0`, `0x2dffc10`, `0x5b25820`, `0x5bdda30` |
| 384 | PLT32 | `0x63f0a50` | same `_Unwind_Resume` PLT |

The existing depth-six analysis follows calls, RIP-relative data, GOT slots,
pointer words, jump tables and read-only objects. Distinct mutable objects are
not equivalent. `strict.json` records every resolved source/copy referent.
Opcode and displacement mutations are negative controls. Registration also
checks every active aligned registry interval before adding the separate
`node115-i11355-info-*` shard.

## Independently built source and license

The source is the unchanged 388-byte body at offset 488 of
[RE-012-info-error-cleanup-115/bodies.bin](../RE-012-info-error-cleanup-115/bodies.bin),
SHA-256 `42339a772e179d04fc388cc3081b1323db607c0f3a5db7c75d4c60163a4d5f9a`.
The complete `bodies.bin` SHA-256 is
`9eb55dfdfb3830299f86f0d722308cb9de72e24a9f062a11f1e14a143411d72f`.
No bytes from these four copies were used as source.

The source packet uses the MIT RE-005 clean-room layout model and locked public
crates. Two fresh Linux Rust 1.95.0 builds were run with
`cargo +1.95.0 rustc -j 5 --locked --release --offline -- -C save-temps`.
Both reproduced the committed `bodies.bin` and `census.json`; the original Inner
function matched 362/388 bytes before placement and 388/388 after resolving its
eight fields. The source census also checks 225 PC32 table entries, CFI and
LSDA evidence. Owner analysis allocates the last three copies to `info-api` by
inheritance. It allocates `0x2ab9db0..0x2ab9f34` to `evm-rpc` by its own caller
evidence (five references), rather than inheriting the source owner. These are
research allocations, not proof of original source ownership.

## Limits

This is bounded byte registration, not four new semantic reconstructions. Real
Rust variant names, non-owning variants and original crate partitioning remain
uncertain. The source packet's allocator, unwinder, dynamic-vtable, integrated
linking and component-scope limitations are inherited. No acceptance gate,
whole-node build, whole-ELF equivalence or component completion is claimed.

## Reproduce

Use Linux x86-64 with Python 3.12.3, capstone 5.0.7, Rust 1.95.0 and cached
locked crates. Regenerate the transient candidate and open-PR exclusion files
on the same base before registration.

```sh
python3 research/work-items/RE-001-node115-exact-copy-registration/search.py --search
python3 research/work-items/RE-001-node115-i11355-info-error-copies/register.py
python3 tools/run_tests.py --only test_i11355_info_error_copies.py
python3 -m unittest tests.test_exact_copy_registration_115 -v
make verify catalogue-check
```

The focused five-test packet check, original exact-copy suite and
`make catalogue-check` pass. `make verify` authenticates the target and imports,
then stops on a pre-existing digest mismatch in the unchanged
`RE-001-node115-l1shared-low-expiry-unwind/MANIFEST.sha256` entry for
`../RE-001-i3914-l1-shared-unwind-rebuilt/verify.py`. That unrelated packet is
not repaired here. The broad `make test` inventory was not run for this focused
change.

The two source rebuild commands and outputs, registration accounting and
negative controls are retained in [offline.log](offline.log). Final sealed-
manifest checks are not appended to the hashed log. `MANIFEST.sha256` covers
every packet file.
