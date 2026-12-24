# RE-012 #3927, dec24 wave 16: MessagePack writer of the gossip config's node addresses (1 FDE, 892 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x52e56d0` is rmp-serde 1.3.0 `Serializer::collect_seq` for a vector of 4-byte node addresses. Every byte
  outside the relocation fields is equal over the complete `.eh_frame` FDE and the unwind record is equal. Component
  node-runtime, tagged `vendored-crates`: the body is rmp-serde code, so it gives no first-party credit.

## Observed

- The only direct caller is `0x5646410` at `0x56464be`, the registered writer of `GossipConfigInner`
  (`RE-012-node115-node-runtime-gossip-config-wave30`).
- Each 4-byte element is written as a newtype variant with the two-character name `Ip`, through the shared
  `serialize_newtype_variant` at `0x52ff6e0`. When the length does not fit 32 bits, elements go to a buffer through
  `0x5a2fe40`, and `0x5306e90` finishes the sequence. All three callees were registered before. The same build gives
  bodies of their sizes that are equal too; they are not claimed again.

## Inferred, not established

- That the elements are `enum NodeIp { Ip(Ipv4Addr) }`. The name `Ip` and the 4 bytes are observed; the type follows
  `RE-002-node115-ip-overrides-node-ip-seq`.
- The other records of the harness are stand-ins. They only keep shared writers separate functions.
- Six codegen units are a build condition, not a finding about the original build.

## The inline hint

`UnknownLengthCompound::from` of rmp-serde has to be inline in `collect_seq`, as
`RE-002-node115-state-sequence-writers` found for 78 other writers. `verify.py` copies the vendored crate to a temporary
directory and adds `#[inline(always)]` to that one function. The crate in `src/` is not changed. Control: with the
unchanged crate the same model at six units gives 890 bytes that differ. Why the original build inlines the function is
not known.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions. Output: [offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so they
are observations, not output of the build. The dependencies are path patches to crates vendored in `src/`; `Cargo.lock`
has no registry entry.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave16/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave16_115
