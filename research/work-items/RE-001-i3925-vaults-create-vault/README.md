# RE-001 #3925: vaults createVault handler `0x2bdd3b0`, `0x54a45a0`, `0x54a4cb0`

- Target: node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `vaults` (issue #3925). Task: close three of the uncovered vaults FDEs.
- Windows: three complete `.eh_frame` FDEs of 1,794 B, registered in `research/byte-windows/vaults-3925-dec24.json`.
- Result: each rebuilt post-ThinLTO function has the FDE length and is **equal outside its 32 relocation
  fields** (raw-equal 1,669 / 1,676 / 1,676 of 1,794 B; 363 of 363 instructions in sequence; 4,998 one-bit
  changes of the target bodies rejected).

## Prior work

`RE-001-node115-part-vaults-03-proof`, `RE-005-node115-vault-address-derivation` and
`RE-001-node115-vault-create-context` read the semantics of this handler (gates, tags, probe order, hand-off).
They did not compile it. New here: a compiled reconstruction of the whole body, for both state layouts.

## Reconstruction (`harness/l/src/state.rs`)

```rust
self.dexs.first().ok_or(L1Err::NoDex).unwrap();                       // 0x156
let name = check_len(req.name.clone(), 100, || L1Err::NameTooLong)?;  // 0x158
let vault = vault_address(&user, &req)?;                              // 0x46dba10
let usd = check_amount(req.initial_usd)?;                             // 0x154, < u64::MAX / 20
let fee = check_amount(req.max_usdc_fee.unwrap_or(0))?;
if let Some(v) = self.vault(user) { return Err(/* mode 2: 0x81, else 0x18 */) }
LazyLock::force(&FLAG);
if self.has_user_state(vault) { return Err(L1Err::UserHasState) }     // 0x1e
self.with(user, &kind, |s| /* 0x2c3d6a0 */)                           // 0x2c3c800
```

`l` has the dex list at +0x7c0, `l2` the same source with everything after `spot` moved by 0xb70. The first and
third window use the same rebuilt body: the two targets differ only in relocation fields (callees).

| Finding | #115 evidence |
| --- | --- |
| The name gate is the generic `check_len` on a clone; `0x158` has no payload, the words at +8/+0x10/+0x18 are left over from the `Ok(String)` arm | `0x2bdd428..0x2bdd448`: stored after the clone was freed |
| The amount error carries the amount | `0x2bdd4f6` |
| The caller lookup is the hybrid `L1Map` (ring / B-tree) `get` with a by-value key | `0x2bdd5cb..0x2bdd72a` |
| A `LazyLock` is forced and its value is not read | `0x2bdd752`, `0x2bdd9b6` (`call_once_force`, std `once.rs:219:20`) |
| The hand-off closure owns the request and the name and borrows user, vault, amounts and a `false` flag | `0x2bdd8d2..0x2bdd970` |

Called functions that are also equal to the target: the ring search (`0x24cd450`, `0x57f8ff0`), the hashbrown
probe `0x3ee6740` and the request drop glue `0x2c9ed60`.

### Inferred, not observed

- All names; the tag type `Kind` needs a payload of 16 bytes (stack slot sharing; an 8-byte payload gives a
  different frame, see the control).
- Codegen-unit placement: the 20-byte key copy, the hash argument and the leftover `0x158` words only appear when
  `L1Map::get`, the user map and `check_len` are inlined from other codegen units at the ThinLTO stage. `bulk` and
  the `other` / `vary` functions exist only to give those units their size and callers. They are harness
  devices, not recovered code.
- The std `unwrap` location reads `state.rs`, not `l1/src/dex_registry/clearinghouses.rs:11:29`: in the target
  the first statement is an inlined accessor of that file.

### Not reconstructed

- Stand-ins, only their call shape is compared: `0x46dba10` (own packet), `0x3bfcf60`, `0x44e0810`, the hash
  `0x4717440`, `0x2c3c800` / `0x5591200` / `0x558f9e0`, and the closure body `0x2c3d6a0`.
- `with` follows the control flow of `0x2c3c800` (891 B) but **does not match it** (770 B in this harness).
  In scratch builds the same source reached 874 B, 186 of 190 instructions, missing only
  `mov rax,[r13]; cmp eax,2; jb; cmp byte [r15+0x42af],0` at `0x2c3c941`, a test whose two outcomes are the same
  call. No window is registered for it.

## Reproduce

From the repository root, rustc 1.95.0, offline, 0 registry packages (`indexmap`, `hashbrown`, `equivalent` are the
vendored copies in `src/node115-risk-spot-hold-reserve/vendor`). No jemalloc is linked and nothing is run.

```sh
P=research/work-items/RE-001-i3925-vaults-create-vault
sh $P/rebuild.sh work/cv-target          # new empty directory
python3 -B $P/packet.py --packet $P --verify
(cd $P && sha256sum -c MANIFEST.sha256)
```

`packet.py` is unchanged from `RE-001-i3925-vaults-create-address-entry`. `offline.log` has the output of
these commands and two controls. No runtime behaviour is claimed.
