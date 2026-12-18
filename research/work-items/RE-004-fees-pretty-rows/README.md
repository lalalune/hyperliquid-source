# RE-004 #3913 · Does ThinLTO reproduce both pretty JSON fee rows?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree ba7c4626f772dc9b39425fe6d1e895ba48f912c1. Static comparison
of two full FDEs. Both qualify after relocation. No gate change.

## Evidence

ELF virtual addresses with exclusive ends. In the FeeTracker serializer at
0x54996a0 the LEA at 0x54997bf selects user_states at 0x9290e5. The load
at 0x54997dd passes the +0xb0 field to 0x5040550 at 0x5499815. The next
argument at 0x5499828 is +0xf8. At 0x549982f the key is referrer_states
at 0x9290f0. The call at 0x549983e reaches 0x509d1c0 which calls 0x5043aa0
at 0x509d2c8. The decoded direct E8 search finds a single caller at each
step down to these rows. Indirect and tail calls remain open.

| Inferred row | Call site | Row extent | Raw equal | Fields | Placed |
|---|---|---|---:|---:|---:|
| Referrer | 0x5043e8d | 0x5198570..0x51989a1 | 966/1073 | 28 | 1073/1073 |
| FeeRow | 0x504083d | 0x54984e0..0x5498989 | 1063/1193 | 34 | 1193/1193 |

The five referrer keys in order are c, n, s, b, n_per_bucket. The three
integer fields all call 0x507d670. Two empty-map tests call 0x4e07ec0.
Immediately after the second call at 0x51986f6 the byte at rsp+8 is loaded
into ECX. The branch at 0x5198702 skips the s entry, carrying CL to the
next field. A successful s entry instead reloads ECX at 0x5198730. The
user keys are r, F, m, l, T. The two map tests call 0x4e07520 and
0x4e086d0 and the two corresponding entries reach 0x506b9c0 and 0x5073440.
The user tag and last key are visible around 0x5498743. Both functions
call the syntax error helper through 0x64e0b08. Key addresses, direct
edges, object symbols, target instructions and hashes are in census.json.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5,
GNU nm and rustc 1.95.0 (59807616e, LLVM 22.1.2). The only executables
run for the comparisons are the build tools and independent Rust tests.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-pretty-rows
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate census.json and bodies.bin with `python3 "$p/census.py" --write`.
The unchanged MIT sources in [referrer-row](../RE-004-fees-referrer-row/)
and [user-row](../RE-004-fees-user-row/) previously gave 1057 versus
1073 bytes and 174 differences outside fields at equal size, respectively.
Those original negative comparisons remain in their own packets. Using
the same locked RE-004-node115-token-info-writers harness, jemalloc,
overflow checks, -O, 16 CGUs, ThinLTO and the same inlining and unswitch
options, change the LLVM import instruction limit to 200 for Referrer
and 400 for FeeRow. These are separate probe settings. The original
compiler options and crate graph are unknown.

## Implementation and comparison

Two builds per row agree on post-LTO STT_FUNC bytes, object references,
CFI and exception tables. Zero raw-equal bodies, 2029/2266 raw-equal
bytes. Only PC32, PLT32 and GOTPCREL four-byte fields with addend -4
are placed at S - P - 4. The replay checks the ten key bindings,
direct FDE starts, _Unwind_Resume PLT and JUMP_SLOT, memcpy GLOB_DAT
and GOT RELATIVE entries. Each of 18128 one-bit mutations fails placed
equality. Substituting n_per_buckeT or f with identical code fails data
binding. The test builds add check.rs to the previous subset fixtures.
They check empty objects, key omission and order, indentation and non-null
values for 32 combinations and both map representations per type.
These are controls on the model.

For both rows, CIE personality, FDE CIE, PC and LSDA references are
checked separately. The CFI programs agree apart from four trailing
DW_CFA_nop bytes in the user object (88-byte versus 84-byte FDE).
The 52 and 80 LSDA bytes agree at 0x392ee4 and 0x3ab49c respectively.
The panic Locations have matching lines 2022 and 2032 and column 9.
The target path has 59 bytes ending in serde_json/src/ser.rs. The
observed build had 71 ending in serde_json-1.0.154/src/ser.rs. The
replay checks both suffixes and omits the checkout-dependent build
path and length from the saved record. Full data identity remains open.

## Results and limitations

The scan of indexed starts with room before the next start found two
more full FDEs per row equal outside those fields. For 0x2767200 and
0x3c1f380, 14/15 direct destinations differ. For 0x28b7450 and 0x3c1ca20,
18/19 differ. No copies credited. Seven distinct supporting functions
agree outside their object fields, including the F and l entry writers.
Their secondary references are observations only. Map equality, map
entries, address and integer entry implementations still differ in
size. No new callee credit. No vtable reference identified in these
rows. The precise nested payload types, runtime implementations,
whole-image placement and component denominator remain open. The
outer JSON collectors 0x5040550 and 0x5043aa0 already have separate
registrations. Next check why the MessagePack collector at 0x5279c20
calls the two address writers before testing the referrer defaults.
