# RE-002 #11389 · ruint `Uint<8, 1>` and `Uint<128, 2>` JSON readers, `Uint<8, 1>` `FromStr` (p12)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Published-crate code (ruint 1.20.1, MIT/Apache-2.0; serde_json 1.0.152), registered with
`dependency: vendored-crates` under `foundation`, the component of the neighbouring alloy-serde and
serde windows. It is not first-party credit.

## Result

Three node #115 FDE extents equal three rustc 1.95.0 harness bodies outside their relocation fields,
and every relocation destination decodes to the same callee, GOT symbol or data in #115:

| #115 | bytes | function |
|---|---:|---|
| `0x29fee40` | 1,501 | `<Uint<8, 1> as Deserialize>::deserialize::<&mut serde_json::Deserializer<StrRead>>` |
| `0x29fe120` | 641 | `<Uint<8, 1> as FromStr>::from_str` |
| `0x2a00130` | 1,479 | `<Uint<128, 2> as Deserialize>::deserialize::<&mut serde_json::Deserializer<StrRead>>` |

3 windows, 3,621 B, 3,281/3,281 non-relocation bytes equal, 85 relocations. Raw output:
[offline.log](offline.log).

`0x29fe120` (641 B) was registered meanwhile from another rebuild (`node115-i3922-sgsweep-29fe120`,
RE-011-i3922-server-glue-unit-sweep); it is compared here but not registered or credited again. `0x29fee40` (1,501 B) was likewise
registered meanwhile as `node115-fp-i3922-block-overrides-29fee40` (RE-011-i3922-block-overrides-readers).
New window here: `0x2a00130`, 1,479 B.

## Observations

- `0x29fe120` was listed with nearest label `ruint 1.21.1 FromStr` and `0x29fee40` with
  `ruint 1.21.1 ... Deserialize`. The bounds check `cmp rcx,0x100` in both fixes the type as
  `Uint<8, 1>` (alloy `U8`); `Uint<16, 1>`, `Uint<32, 1>` and `Uint<64, 1>` give other code
  (control 3 covers `Uint<16, 1>`).
- `0x29fee40` reads `[r14+0x48]` (disable_recursion_limit) before `[r14+0x49]` (remaining_depth):
  serde_json is built with `unbounded_depth` (control 2). Call sites: `0x22a7170` (inside the serde
  `Option<T>` Deserialize window `0x22a7090`) and `0x29aed50`.
- `0x29fe120` has no `mov rax,rdi` sret return and tail-jumps to `from_str_radix_pow2` `0x29fd310`
  (already registered as `node115-w2-thinlto-29fd310`, not credited here): it is internal to the
  codegen unit of the reader. The harness reproduces that with 2 codegen units for the probe crate
  only (`[profile.release.package.ruint_u8_probe]`); at 256 units `from_str` is a separate external
  function and neither window matches (control 1).
- Four error-path calls of the reader go to `drop_in_place<serde_json::Error>` `0x29e1a00` and one
  to `0x29ecce0`; the harness has one copy. verify.py accepts that only because the two #115 copies
  have one length and equal bytes outside their rel32/RIP fields (both already registered, not
  credited here).
- `0x2a00130` is the `Uint<128, 2>` reader that `alloy_serde::quantity` uses for `u128` fields
  (call sites `0x29aebe2` in the already registered `quantity::opt` window `0x29aeb00`, and
  `0x1d6f288 0x1e47bbc 0x1e47c68 0x1e4886b 0x1e48db4`). It comes from a second probe crate,
  `fees_probe`: a struct with two `quantity::opt` and two `quantity` u128 fields plus one direct
  `FromStr` user, at 2 codegen units. With one `quantity::opt` field only, or in the same crate as the
  U8 probe, the reader keeps an extra `mov rax,rbx` sret return (1,482 B); control 4 removes the two
  plain fields and loses this window. Its `FromStr` callee differs in shape: the harness calls a
  664-byte `from_str`, #115 a 124-byte wrapper `0x29fe0a0` (registered, not credited). verify.py checks
  only that the destination is a function start, so that callee is not claimed as matched.
- Panic `Location` records are compared field by field (length, line, column; the file pointer is a
  relocation). They match once the registry crate directories are remapped onto
  `/home/ubuntu/hl/code_Mainnet/z_vendor/<crate>`, the path #115 carries (`remap` in targets.json).

## Method and inputs

The harness bodies come from a real build of unmodified published crates; no #115 bytes or decoded
values are copied into bodies.bin (relocation fields are zeroed there). Versions follow
research/work-items/RE-002-node115-data-objects/versions.tsv: ruint 1.20.1 (see
RE-002-i11389-p12-ruint-wrapping-pow), serde/serde_core 1.0.229 (yanked on crates.io, pinned in
Cargo.lock), serde_json 1.0.152, alloy-serde 2.6.1. ThinLTO, opt-level 3, overflow checks.

## Reproduce

From the repository root on Linux x86-64 with rustc/cargo 1.95.0, Python 3, capstone and the
locked crates in the local cargo registry (offline):

```sh
p=research/work-items/RE-002-i11389-p12-ruint-u8-serde
python3 $p/verify.py            # committed bodies vs #115, every destination decoded
python3 $p/verify.py --build    # also rebuild the harness and require the same bodies
python3 $p/verify.py --controls # four source/profile changes and the windows they lose
(cd $p && sha256sum -c MANIFEST.sha256)
```

The probe is built, never run; the captured binary is only read.

## Unknowns

- The first-party caller at `0x29aed50` is unregistered; which alloy field reads U8 there is not
  established here.
- Which alloy type holds the four u128 fields at the `0x1e47...` call sites is not established; the
  harness struct `Fees` stands in for it.
