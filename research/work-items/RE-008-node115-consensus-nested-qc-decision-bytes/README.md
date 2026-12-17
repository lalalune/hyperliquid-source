# RE-008 · Partial compiled-byte comparison of the #115 nested certificate decision

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `consensus`, lane approach B (consensus bodies missing from the byte registry).
ELF virtual addresses, ends exclusive. No node or visor execution, keys, network or chain use.

## Question

The nested certificate decision `0x595fd20..0x596000d` (749 B, FDE in `node/src/consensus/types.rs`,
panic Location line 119 column 17) is reconstructed semantically in
[`src/node115-nested-certificate-decision`](../../../src/node115-nested-certificate-decision/README.md)
and had no window in the byte registry (`research/byte-windows.json` and its shards). How close can
independently written Rust get to its compiled bytes?

## Result (partial)

| Window | Length | Raw equal | Relocation bytes | Equal outside relocations | Qualified |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x595fd20..0x596000d` | 749 / 749 | 326 | 60 | **315 / 689** | no |

This packet **localizes** the remaining difference; it does not match the body. The window is not
added to the byte registry. Bytes 0..51 and 458..748 (result copy-out, the hardfork panic, all three
landing pads) are equal outside relocations except offset 631. Offsets 52..457 differ because three local
choices differ and shift everything between them: (1) the order of the error tag store against its
payload stores, (2) the order of the `0x13` / `0x20` tests and the register holding the tag
(`ecx` in #115, `eax` here) when the verifier result is dropped, (3) the genesis temporary's 32-byte
zero hash is stored before, not after, the round words. The instruction sequence is otherwise the same.

## Observations (offline.log)

- LSDA (`target_facts.py`): the verifier call `0x595fda3` and the panic call `0x595ffd5` unwind to
  `0x595fff8`, which drops the 0x48-byte error at `[rsp+0x78]`; the equality call `0x595fe70`
  unwinds to `0x595ffdd`, which drops the 0x68-byte genesis temporary at `[rsp+8]` with `0x5953240`;
  a failing drop there reaches the terminate pad `0x595fff2` (action 1).
- `0x5953240` starts with `neg rcx; jo` on word 0: word 0 equal to `i64::MIN` selects a B-tree
  drop loop, otherwise word 0 is a capacity of 96-byte elements freed with `sdallocx`.
- Panic template `0x437ed9`: "observed qc for newer hardfork, crashing. current=.., observed=.., qc=..";
  Location `0x64b68b0` points to `node/src/consensus/types.rs` line 119 column 17.

## Inferences

- The certificate's first field is a two-representation map, `BTree(BTreeMap)` or
  `Vec(VecDeque<(K, V)>)` with 96-byte entries (niche `i64::MIN` in the capacity word), compared by an
  outlined `PartialEq` that can unwind; the B-tree drop loop keeps the genesis drop outlined, which is what
  creates the landing pad. A plain `VecDeque` field drops the pad and the frame.
- The result type is `Result<(), E>` with `Ok` as niche tag `0x2e`; `E` has 46 variants, a byte tag
  (some variant has a byte-aligned field at +1), size 0x48; tags `0x10` (two `String`s at +8, +0x20),
  `0x13` and `0x20` (one `String` at +8) are the only ones that own heap data. Variant names other than
  the four semantic ones are placeholders.
- The context reaches `verify` through a shared reference that is not `readonly` (interior mutability):
  the #115 body reloads `ctx.hardfork` for the panic after the call. A read-only context keeps the pair in
  callee-saved registers and grows the frame (variant `ctx_readonly`, 736 B).
- The pre-built mismatch error is held as `Err(..)` across the verifier call (variant `err_local`,
  holding the bare error, stores the tag last; it scores 321 / 689 positionally but moves the store order
  away from #115).
- Codegen of this body depends on the rest of the crate: removing the unrelated layout probe in `main` gives
  759 B (variant `no_layout_probe`). This is a build-context sensitivity, not a source claim.

## Unknowns

- Source shape behind the three remaining local differences; real names of the error variants and of the
  map key/value types; whether the `String` payload variants carry extra fields (`BadA` as a tuple gives 742 B).

## Reproduce

```sh
P=research/work-items/RE-008-node115-consensus-nested-qc-decision-bytes
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/rebuild.py              # recompare committed excerpt and negative controls
python3 -B $P/rebuild.py --build      # rebuild under work/ and regenerate records
python3 -B $P/target_facts.py         # LSDA, template, Location, Qc drop head
python3 -B $P/variants.py             # source variants table
python3 -B -m unittest tests.test_node115_consensus_nested_qc_decision_bytes
```

Build: rustc 1.95.0, release ThinLTO, overflow checks, explicit `codegen-units=16`, tikv-jemallocator 0.6.0,
`-Wl,--emit-relocs` (link-time only). No component gate changes.
