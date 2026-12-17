# RE-001 · #3917 · BridgeRequest hash dispatcher 0x4526230

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `89d0e0cd3`.

The 8-arm `BridgeRequest` dispatcher (jump table 0x7d3708) was listed as an unregistered companion FDE
in [RE-011 bridge closure](../RE-011-node115-bridge-closure/). Every callee it reaches is already
registered: the tag encoders 0x44e82d0, 0x44e6980, 0x44e96a0, 0x44ea040, 0x44e6c40 and the tag 4
adapter 0x3676390 ([batch 7](../RE-011-node115-bridge-identity-batch-7/)).

## Observations

- 0x4526230..0x4526e40 is one complete .eh_frame FDE (3,088 B). No registered window overlapped it.
- [probe/](probe/) compiles a Rust 1.95.0 model (opt-level 3, overflow checks, ThinLTO, 16 codegen
  units, cdylib) whose `Req::hash` section is 3,088 B with 59 RELA fields (236 B) and **0 differing
  bytes outside those fields**.
- [verify.py](verify.py) blanks the function and the jump table, then binds every field from the
  rest of the ELF: 9 GOT slots from unique `.rela.dyn` RELATIVE/GLOB_DAT entries (convert 0x3675e90,
  Keccak absorb 0x5cda910 and finalize 0x5cdad40, jemalloc malloc/sdallocx, `handle_error`,
  `alloc::fmt::format_inner` 0x141e3a0, the role `Display` 0x457cf20, memcpy), the six direct call
  targets above (each an FDE start), `_Unwind_Resume` through its PLT stub, the jump table, and six
  literals that each occur once in .rodata (the `modify{}` format template at 0x44ae2e and the five
  ABI labels at 0x7d3b74..0x7d3be2).
- After placement the body equals the target over all **3,088 bytes (raw-equal)**. All 118 single
  ±1 addend shifts are rejected.
- The probe jump table (8 PC32 entries) placed at 0x7d3708 equals the 32 target bytes. This is
  recorded in records.json but not registered: the registry has no .rodata windows.
- Negative control: [control/probe.rs](control/probe.rs) differs from the probe only in the tag 5
  arm (tuple built in one expression with inline address clones). It also compiles to 3,088 B with 59
  fields, but after placement 74 bytes differ, starting at 0x452681a.

## Inferences

- Source shape: `match *self` binds the Copy fields by value, and each arm builds a tuple and calls an
  inlined `keccak256(encode(tuple))` helper, which is ethers-core `keccak256` over tiny-keccak
  `Keccak::v256`. The tag 0 label is `format!("modify{}", role)` with a temporary copy of the role.
  Tag 4 forwards to the batch 7 adapter. Tag 6 destructures the converted validator set with `epoch`
  first. Tag 5 clones both addresses before building the label string.
- Enum layout read from the loads: tag 0 role +1, is_add +2, address +3, nonce +0x18; tags 1..3 two
  u64 at +8/+0x10; tag 4 payload +8; tag 5 addresses +1/+0x15, two u64 at +0x30/+0x38; tag 6 nonce +8,
  payload +0x10; tag 7 nonce +8, `Vec<H256>` at +0x10.
- Names (`Req`, field names, `abi_hash`, the extern helper names) are inferred labels.

## Unknowns and limits

- The probe uses opaque `extern "Rust"` stand-ins for the encoders, convert, absorb and finalize,
  and a 144-byte opaque payload. It reproduces this function only, not the callee bodies (registered
  elsewhere) or the original crate layout.
- Several source spellings were tried. The ones kept are those that reproduce the bytes. The exact
  original spelling (for example how the role temporary arises) is not established.
- The LSDA (.gcc_except_table) for this FDE and the literal placement order are not compared.
- No gate change. The bridge identity gate stays false.

## Replay

```sh
p=research/work-items/RE-001-i3917-bridge-request-dispatcher
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -m unittest tests.test_bridge_i3917_request_dispatcher_115 -v
```

verify.py builds probe/ and control/ offline from crates.io (tikv-jemallocator 0.6.0, locked) with
`cargo +1.95.0`. It never runs the node. [offline.log](offline.log) holds the commands and outputs.
`python3 -B register.py` re-adds the window and evidence digests to the registry.
