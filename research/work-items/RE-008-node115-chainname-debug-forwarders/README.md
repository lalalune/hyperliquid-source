# RE-008 · Two <&ChainName as Debug>::fmt forwarders (#3926)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses.

0x57d15b0 was an unregistered 47-byte FDE that the
[FDE residual ledger](../RE-001-node115-fde-residual-ledger/residual.tsv) attributes to consensus by
neighbourhood only. A same-shape scan found its unattributed twin at 0x14c2880. Both format the
chain-name enum (`Local`, `Sandbox`, `Testnet`, `Mainnet`) that
[src/node115-chain-name-codec](../../../src/node115-chain-name-codec/src/lib.rs) models, so both belong to the
`constants` component, not consensus.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) holds the node digest, the toolchain versions, the full
[verify.py](verify.py) output, the target disassembly and the name and length tables.

Proof of change: the [cargo harness](harness/) (release, `lto = "thin"`, opt-level 3, overflow checks,
default CGUs), [records.json](records.json) and [bodies.bin](bodies.bin) (the linked 47-byte harness function).

Runtime logs: none. Only cargo and rustc ran. The captured ELF is read, never executed. No networking.

## Observations (from offline.log)

| Target FDE | Bytes | Raw equal | Non-relocation equal | Length table | Pointer table |
| --- | ---: | ---: | ---: | --- | --- |
| 0x57d15b0 | 47 | 40 | 39/39 | 0x458700 = 5, 7, 7, 7 | 0x64b1120 -> Local, Sandbox, Testnet, Mainnet |
| 0x14c2880 | 47 | 39 | 39/39 | 0x458700 (shared) | 0x63fa528 -> the same four names |

- The only differences are the two `lea rcx,[rip+d]` table displacements at +12 and +23. Writing
  S + A - P for the observed table addresses into the harness body reproduces every target byte.
  Flipping any other byte fails the comparison. Two cargo builds give identical binaries.
- The vtable at 0x64b8458 is {null drop, size 8, align 8, 0x57d15b0}, the layout of a `&T` Debug vtable.
- **Negative control.** The harness bin `one` has the `&ChainName` vtable user only. There rustc emits the same
  47-byte forwarder with a 4-byte relative name table (`movsxd`), which matches only 22/39 non-relocation
  bytes. The bin `two` also formats `ChainName` directly in the same module. It emits the target form:
  `shl eax,3`, an 8-byte length table and an absolute pointer table in `.data.rel.ro`.

## Inferences

- In each target module the name table probably has a second user, as in `two`. With a single user, the table is
  converted to the relative form, which the target does not contain. This is consistent with the
  harness results. The original second user is not identified.
- The function is the derive(Debug) body for the enum, inlined into `<&T as Debug>::fmt` with
  `Formatter::write_str` inlined through the `dyn Write` vtable slot +0x18 (ThinLTO cross-crate inlining).

## Unknowns

The original crate and module that contain the two forwarders, and the second table user, are unknown.
The remaining same-shape forwarders found by the scan (about 20, for other enums) are not part of this packet.

## Credit

One newly registered, relocation-qualified `constants` window: 0x14c2880 (47 B). 0x57d15b0 is
**already registered** as `node115-upper-twin-57d15b0` (56576ff20, masked twin). Its comparison here
corroborates that registration and takes no credit. No consensus byte credit. No gate change.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-chainname-debug-forwarders
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```
