# RE-001 · #3906 · MultiSig hash-bytes encoder at 0x3d37e80 (partial: unmatched same-extent candidate)

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing was executed; all node
facts come from a static read of the ELF.

## Result

The compiled `multi_sig_hash_bytes` has the node FDE length (1,709 bytes) and 1,467 raw-equal bytes. 102 bytes
differ outside the 38 relocation fields, all in one block (offsets 0x183..0x1f0) where the stores that
build the `MultiSigVecData` value come in another order. That makes it a **candidate, not a match**. The window
is registered with the label prefix `unmatched same-extent candidate` under component `action-wire`. Every
relocation field reaches the node function it should: 30 equal, 7 registered node windows of the same callee (rmp
`write_str`, `serialize_newtype_struct`), 1 stand-in for the Action hash-bytes dispatcher `0x36c5720`. These are
the outputs of `tools/candidate.py --check` in [offline.log](offline.log).

## Observations (static, #115)

- `0x3d37e80` has no direct caller. Its only reference is the RELATIVE slot `0x64e8f88`, called at `0x36c5944`
  inside `0x36c5720`, the jump-table dispatcher that encodes an Action (tag byte, then rmp). The MultiSig arm
  re-enters the dispatcher for the inner action ([offline.log](offline.log), `xrefs.py`).
- Body: call `0x36c5720(&payload.action)`; on Err the 112-byte Error is copied to the caller with `movaps`.
  Then it clones the 72-byte `Signature` vector in a loop, allocates `[0x02]`, and serialises five fields in array
  form (`write_array_len(5)`, field names only in struct-map mode): `signature_chain_id` (U256 serialize
  `0x41fa1b0`), `multi_sig_user` (inlined H160 hex: `to_hex_raw` + `write_str`), `signatures`
  (`serialize_newtype_struct("UnvalidatedCollection")` `0x419f340`), `outer_signer` (H160 serialize `0x422f880`),
  `inner_custom_vec` (rmp `serialize_bytes` `0x4199e30`). Err gives Error tag 0xc1 (E193, rmp encode error); Ok
  gives `out.extend(bytes)` (`0x3d81700`) and Ok tag 0x1a2, then the value is dropped (`0x3d0f000`).
- Field names and the `MultiSigVecData` type agree with the reader in RE-001-multisig-vec-bytes-2fb79c0.

## Source ([src/lib.rs](src/lib.rs))

`multi_sig_hash_bytes` reads `multi_sig_user` and `outer_signer` before the inner call, then builds the struct and
calls `rmp_serde::to_vec` after `vec![2u8]`. The Error model is the 418-variant RE-005 layout of
RE-001-node115-p06-millis-error with one change: E417 holds a `u128`, so Error is 16-byte aligned.

Build settings and devices (these are not claims about the source of the node):
- `codegen-units = 3`. With 16 the encoder is 1,597 bytes (offline.log, control 1).
- Two never-inlined users of a `serialize_bytes` field (`bytes_company_one/two`), so the rmp `serialize_bytes`
  has more than one user, as `0x4199e30` does in the node.
- Without the `u128`, the encoder is 1,718 bytes (offline.log, control 2).

## Unknowns and next step

The remaining block: in #115 the fields are stored in declaration order after the inner Vec. Here the cloned
`signatures` Vec is written first. This is an inference from scratch builds (not in offline.log): the clone
instance `<Vec<Signature> as Clone>::clone` sits in another codegen unit than the encoder. If so, the clone is
not inlined before MemCpyOpt and its result is written straight into the field. Builds that put the clone in the
same unit as the encoder also inlined `Vec::spec_extend`, which #115 calls out of line. The next step is a
codegen-unit layout (see the cgusim tool in RE-012-node115-tcp-write-polls) that keeps the clone with the encoder
and `spec_extend` out of line.

## Reproduce

    bash research/work-items/RE-001-node115-p06-multisig-hash-bytes/build.sh $TMPDIR/pm
    python3 -B research/work-items/RE-001-node115-p06-multisig-hash-bytes/tools/candidate.py research/work-items/RE-001-node115-p06-multisig-hash-bytes --write --objects $TMPDIR/pm/objects
    python3 -B research/work-items/RE-001-node115-p06-multisig-hash-bytes/tools/candidate.py research/work-items/RE-001-node115-p06-multisig-hash-bytes --check
