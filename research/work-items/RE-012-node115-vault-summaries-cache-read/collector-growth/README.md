# RE-012 #3921 | Which reserve path grows the vault response?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 2c805381113feb492106d1a1f7125d14f4204835.
Static comparison of src/node115-info-vault-summaries-select and the target.
Only this evidence directory changes.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, GNU nm 2.42 and
rustc 1.95.0 (59807616e). Use fresh offline locked release builds with
ThinLTO, eight codegen units and overflow checks.

```bash
set -e
d=research/work-items/RE-012-node115-vault-summaries-cache-read/collector-growth
mkdir -p work/i3921
for i in a b; do
  CARGO_TARGET_DIR="$PWD/work/i3921/$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings" cargo +1.95.0 build --release --offline --locked --bin recon --manifest-path src/node115-info-vault-summaries-select/Cargo.toml
  python3 "$d/growth.py" work/i3921/$i >work/i3921/$i.json
  cmp "$d/comparison.json" work/i3921/$i.json
done
python3 -m unittest tests.test_info_vault_summaries_select_115
```

## Evidence

- Change types: non-ui
- Test results: see offline.log for the two builds, corruptions and focused tests.
- Proof of change: The parent packet uses a growth stub. The compiled collector now connects to both complete RawVec bodies in this crate's build, including the alignment and stride arguments and the reallocation branch.
- Runtime logs: comparison.json retains both sides of the call and full object, linked and target helper bytes. No captured binary execution.

## Implementation and comparison

ELF VAs. The lock payload calls 0x235d840 at 0x2a4a6af and 0x2a4a9cf.
After the first allocation (480 bytes), 0x235da1f compares length to
capacity. Fallthrough at 0x235da2a agrees for 23 bytes through the call
opcode with the Rust collector at +425. The four displacement bytes lead
to 0x231e050 and the linked do_reserve_and_handle, respectively.
Additional count 1, alignment 8 and stride 120 select minimum capacity 4.
0x231e067 checks addition overflow. For four occupied slots the maximum
of double capacity, required length and minimum is eight. The call at
0x231e0af reaches finish_grow at 0x231dc90. Its product check includes
the bound 2^63 minus alignment. A live allocation and 960 requested
bytes take the ordinary realloc branch at 0x231dd0b via GOT 0x64df588.
On success 0x231e0ba updates pointer and capacity.

Actual FDE extents are 142 and 233. Respectively 130 and 217 object bytes
agree raw. All others are within the three and four recorded four-byte
PLT32/GOTPCREL fields. Each call checks its opcode, decoded target and
linked symbol, following RELATIVE slots. The allocator names are inferred
from linked Rust calls. Allocator and error handler bodies remain unchecked.
The verifier rejects a 112-byte stride and a one-byte change to the
finish_grow displacement.

## Results and limitations

No new window or gate requested. The foundation catalogue already includes
both functions. The whole collector still differs (586 versus 792 bytes).
Next test the collector across multiple reallocations with the growth stub
removed. No claim about allocation failure unwinding or whole ELF identity.
