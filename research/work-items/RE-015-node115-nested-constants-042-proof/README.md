# RE-015 #3909 · Chain in the binary-index warning

Component `constants`, foundation adapter boundary. Non-UI, worker nested-constants-042.
Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue base `9db3ecb8aeb997a60d0e196669550811521923cf`. ELF VAs throughout.

## Question and change

Which type does the warning print between `[chain: ` and `] @ [binary_index: `?
The catalogue credits 0x14ce860 as a foundation twin of 0x14ce560
(100/120 raw, destinations unverified). The existing RE-008-node115-chainname-debug-forwarders
and RE-015-node115-chain-name-tables-data packets establish the formatter and tables.
This packet connects the production argument to that formatter through a fresh
specialization of the bounded writer. Coordinator candidate for refining the existing
0x14ce860 entry only, with zero additional membership or gate credit.

`src/global-constants/identity/chain_debug/app/Cargo.toml` defines a link probe.
Its main forces value and borrowed Debug via `gconst_gc`. The new MIT
`probe.rs` retains both forms and adds `LimitedDisplay<&Chain>`, using the same
sibling gc source and the existing `src/node115-base/src/limited_display.rs` adapter.
Only the comparison functions are evidence for production. Neither main is attributed
to the node. No shared files change.

## Static observations

* The fallthrough path in FDE 0x15a12e0..0x15a2021 passes two conditional
  branches before the print. At 0x15a1303 it saves incoming DL at rsp+15.
  At 0x15a142b it takes that byte's address and stores it at rsp+0x120.
  The pair at rsp+0x40 and +0x48 holds the address of that reference and
  the callback loaded by 0x15a14b0. With the argument array at rsp+0x10,
  this is zero-based slot 3. The six-placeholder template at 0x43378f
  independently places slot 3 after the chain label. The indirect call
  at 0x15a14f3 resolves to 0x5c9b830 (catalogued stdio _print).
* Callback FDE 0x14ce860..0x14ce8d8 sets a 10,000-byte budget. The error
  branch goes to +115, successful exhaustion goes to +88 for a five-byte
  suffix write, and ordinary success returns at +87. The probe matches
  102/120 bytes raw and 100/100 outside the five four-byte fields below.
  No code bytes are rewritten. See [offline.log](offline.log) for both
  byte streams, ELF symbol/addend records, raw differences and controls.

| Field | Node destination | Independent check |
| --- | --- | --- |
| +26 PC32 | 0x14c2880 | Borrowed Debug 39/47 raw, 39/39 outside +12 and +23. Probe length symbol names gconst_gc Chain. Both images resolve lengths 5,7,7,7 and four RELATIVE entries in Local, Sandbox, Testnet, Mainnet order. |
| +38 PC32 | 0x63fa498 | Null drop, size 16, alignment 8. Three RELATIVE slots for write_str 0x14cd3b0 and write_char 0x14c3e40 (73/73 and 251/251 raw), then write_fmt 0x14c3f60 (12/19 raw, 11/11 outside +9 and +15 which return to this vtable and the same write GOT slot). |
| +45 PC32 | 0x43b857 | Same single-argument c0 00 format stream. |
| +61 GOTPCREL | 0x64df6f0 | RELATIVE to 0x1680500, 448/448 raw against symbol core::fmt::write. |
| +103 PC32 | 0x464cab | Same literal `[...]`. |

**Inference.** The fourth warning argument uses bounded Debug of a borrowed
Chain. The callback passes its input to the forwarder, whose extra dereference
before the byte lookup agrees with the caller's reference storage. All four
names fit without exhaustion. No inference about out-of-range bytes, the
upstream selector, alternate paths, the original type spelling, or node-wide
identity. The caller check covers selected dataflow sites on the fallthrough
through the print, with intervening instructions inspected manually. It does
not rebuild the whole caller, prove execution, or compare unwind encodings.
The FDE reader decodes .eh_frame and cross-checks the header.

## Reproduce from repository root

```sh
p=research/work-items/RE-015-node115-nested-constants-042-proof
bash "$p/replay.sh" >work/042-replay.log
diff -u "$p/offline.log" work/042-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script builds twice serially with rustc +1.95.0, edition 2021, -O,
overflow checks, ThinLTO at link and --emit-relocs. Direct rustc inputs need
no dependency resolution. It compares binaries, then uses Python, Capstone
and pyelftools versions in the log. Only work/ receives build output. Neither
ELF runs. The verifier checks the pinned digest first, then independently
corrupts in-memory copies of two actual .rela.dyn addends, replacing Testnet
with Mainnet and write_str with write_char. Both must fail by name.
No node, service, public network or runtime fixture was used.

Base checks on the revision above: `make doctor` passed. `make verify`
verified 39 imported files and pinned repositories, then stopped in
tools/verify_packets.py with `Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`
(RE-008-i3919-order-batch-emulation-115). Packet replay and manifest checks
are isolated. No full-suite claim.
