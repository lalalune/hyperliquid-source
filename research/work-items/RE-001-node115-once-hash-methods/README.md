# RE-001 #3929 · Signed transaction hash cache methods

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, vendored-crates, following RE-002-node115-alloy-signed-hash
for the analogous tag 4. Seven empty-attribution S3 rows. No gate change.

## Observations

Addresses are ELF VAs. Each initializer is 73 bytes. Each vtable starts
with three words (0,8,8). The two following RELATIVE entries select the
methods below in order. Matching compiler slots are ABS64 relocations to
FnOnce::call_once's vtable shim and Once::call_once_force's closure.
Each pair shares one unlinked body. The operand at +30 is the displacement
of the signature argument. The tag is passed in ECX for the first three.

| Tag | Displacement | Call site | Initializer | Vtable | +24 | +32 | Hash call |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 160 | 0x3ef3c99 | 0x43503e6 | 0x64874d0 | 0x4354480 | 0x434fc70 | 0x432a100 |
| 2 | 176 | 0x3ef3c43 | 0x435042f | 0x64874f8 | 0x4354420 | 0x434fdd0 | 0x4329d90 |
| 3 | 208 | 0x3ef3c6c | 0x4350553 | 0x6487638 | 0x4354220 | 0x434fd20 | 0x43296b0 |
| typed | 224 | 0x3ef42dd | 0x43502c2 | 0x64876b0 | 0x43542c0 | 0x434fcd0 | 0x3ef3cc0 |

The first three sites belong to 0x3ef3bd0..0x3ef3cbb, also examined
in RE-001-node115-abci-buffered-leaves. The last site belongs to
0x3ef3d40..0x3ef45a1. The 115-byte dispatch at 0x3ef3cc0 selects
five arms by signed offsets relative to 0x7bec40. Its tag 1, 2 and 3
arms independently supply the same tag constants to the same destinations.
The Location objects at 0x64874b8 and 0x64876d8 point to std sync/once.rs
219 columns 20 and 49. The GOT slots 0x64df9f0 and 0x64df830 resolve to
0x5c87d50 and 0x1680c10 respectively. These agree with the compiler's
Once::call and unwrap_failed references by role.

Each tagged method spans 82 bytes with 70 raw matches and 70/70
stable bytes. Each typed method spans 77 with 65 raw and 65/65 stable.
Exclude 0x434fdd0, an already attributed rust-std row, and the four
initializers from credit. Seven complete disjoint FDEs total 480/564
raw and 480/480 outside 21 relocations. bodies.bin holds 323 bytes
at four source offsets. census.json gives ends exclusive, source and
target hashes, target hex, decoded references, supporting comparisons,
jump table and frame programs.

## Inference and limits

The stock alloy-consensus 2.1.1 Signed::hash users for TxEip2930,
TxEip1559, TxEip4844 and EthereumTypedTransaction<TxEip4844> reproduce
these methods. The last is a compatible dispatch shape. Exact nominal
types are unresolved. Keeping a second direct hash use prevents inlining
the typed hash here. Without it the typed closure grew to 1347 bytes.
The probe hash callees themselves are 919/919/919/1028 bytes against
871/871/872/115 on target. No credit for those callees, runtime helpers,
other data, transitive unwind, final link layout or whole-ELF identity.

Only actual four-byte PLT32, PC32 and GOTPCREL fields with addend -4
are masked. Each displacement is resolved and checked separately.
A one-bit change to any field passes the mask and fails resolution.
A one-bit change to each stable byte fails comparison. Swapping slots
breaks role assignment. The frame comparison includes CIE, CFA and
absence of LSDA. A shortened range fails. Two fresh builds must agree.

## Reproduce

From the root with the locked Cargo cache, Python 3.12 and Capstone
5.0.7. The probe reuses the lock, allocator and driver pattern from
RE-002-node115-alloy-signed-hash. Cargo.toml.in is copied under work/
for the relative allocator path. Rust 1.95.0 (59807616e), release,
opt-level 3, checked overflow, ThinLTO, one codegen unit, -C save-temps.
Only the saved uses object is compared. No linked binary is run.

    D=research/work-items/RE-001-node115-once-hash-methods
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/once-hash-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    python3 -m pytest -q tests/test_register_census_delta.py tests/test_byte_window_overlaps.py tests/test_fde_extents.py tests/test_byte_windows_io.py
    make verify catalogue-check

Use a new directory. For initial generation add --write to the census
and --register to registration before make catalogue.
