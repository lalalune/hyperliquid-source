# alloy-consensus TxHashable::tx_hash for EIP-2930, 1559, 4844 and 7702 transactions in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3918
(found on the evm-p01 part list; the code is the alloy-consensus dependency, not first-party evm).

## Result

Four complete FDEs, 5,014 bytes in all, match outside their relocation fields: 4,510 bytes raw-equal, the other
504 bytes in 136 four-byte relocation fields. Each relocation symbol selects one target address within its body.

| Start | End | Type | Type byte | Bytes | Raw-equal | Codegen units | Registry |
|---|---|---|---:|---:|---:|---:|---|
| 0x176f0b0 | 0x176f596 | TxEip4844 | 3 | 1,254 | 1,126 | 2 | newly registered |
| 0x176f5a0 | 0x176fa86 | TxEip2930 | 1 | 1,254 | 1,126 | 2 | newly registered |
| 0x1768190 | 0x1768675 | TxEip7702 | 4 | 1,253 | 1,129 | 3 | already registered (node115-tokio-alloy-fixed-1768190) |
| 0x1769d00 | 0x176a1e5 | TxEip1559 | 2 | 1,253 | 1,129 | 3 | already registered (node115-tokio-alloy-fixed-1769d00) |

New credit: 2 windows, 2,508 bytes, 2,252 raw-equal (dependency vendored-crates, component foundation). The 7702 and
1559 rows reproduce extents that RE-002-node115-tokio-alloy-fixed registered earlier; they are kept here as a
cross-check of the same build recipe and are not registered again.

## What the code is

Observed in the node: each body is called only by the two 77-byte methods of one Signed<T>::hash OnceLock vtable
(call_once_force closure and its vtable shim; see RE-011-evm-signed-once-176d330 and
RE-002-node115-alloy-signed-eip4844-hash, which register those callers). Each body calls two GOT slots that hold
the alloy-consensus RlpEcdsaEncodableTx helpers of its own type (rlp_encode_fields, rlp_encoded_fields_length;
records.json type_helpers gives slots and values), ruint Uint Encodable for the signature r and s, the sha3-asm
Keccak absorb and squeeze routines, and panic Locations in z_vendor/alloy-consensus/src/transaction/rlp.rs and
z_vendor/alloy-rlp/src/header.rs. The transaction type is an immediate (mov byte ptr [rax], imm8).

Inferred: the source is the default method of alloy-consensus 2.1.1 src/transaction/rlp.rs

    fn tx_hash_with_type(&self, signature: &Signature, ty: u8) -> TxHash {
        let mut buf = Vec::with_capacity(self.eip2718_encoded_length(signature));
        self.eip2718_encode_with_type(signature, ty, &mut buf);
        keccak256(&buf)
    }

inlined into TxHashable::tx_hash with ty() folded to the type constant. alloy-consensus 1.7.3 has the same
function text.

## Build recipe

harness/ is a two-crate probe: uses/src/lib.rs forces Signed<T>::hash for one type selected by a cargo feature;
src/main.rs installs the jemalloc stand-in of RE-002-node115-deps-wave-join. rustc 1.95.0, opt-level 3,
overflow checks, thin LTO, CARGO_INCREMENTAL=0, no RUSTFLAGS (verify.py adds -C save-temps for the final crate
only, to read the post-LTO objects). Pins that change the bytes (harness/Cargo.lock):

- alloy-primitives 1.7.3 with asm-keccak and keccak-asm 0.1.6 (the keccak calls go straight to sha3-asm, as in #115);
- ruint 1.18.0 (with 1.21.1 the U256 bit-length code differs); this needs alloy-trie 0.9.5 and nybbles 0.4.6;
- bytes 1.11.1.

Build devices, not claims about node source:

- Codegen units 2 (EIP-2930, 4844) or 3 (EIP-1559, 7702). sweep.sh records the size of the out-of-line body for
  1, 2, 3 and 16 units per type (offline.log).
- One build per type (cargo feature).
- A Vec<u64> reserve in run() gives RawVecInner::do_reserve_and_handle a second element layout, so the call keeps
  its elem-size and align arguments (mov ecx,1; mov r8d,1) as #115 does.
- Unlike RE-002-node115-alloy-signed-eip4844-hash, the probe does not call tx_hash directly: with that extra caller
  the type stays a register argument instead of an immediate.

## Limits

- Relocation fields are masked. Within each body every relocation symbol binds one target address and distinct
  symbols bind distinct addresses; the two per-type helper slots are checked by type name and by their relative
  relocation. Data referents (Locations, BufMut function pointers) are bound but not compared byte for byte.
- Three more TxEip4844 tx_hash bodies of other callers (0x1717300, 1,232 B; 0x2987e90 and 0x59fad40, 1,386 B)
  are not compared here.
- Owner: alloy-consensus (MIT OR Apache-2.0), dependency vendored-crates. Probe and scripts are MIT. No gate changes.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0. The build fetches the crates pinned in harness/Cargo.lock. No captured
code runs.

    p=research/work-items/RE-002-node115-alloy-typed-tx-hash
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/verify.py"
    python3 "$p/verify.py" --rebuild
    bash "$p/sweep.sh" "$TMPDIR/sweep"
    python3 -m unittest tests/test_alloy_typed_tx_hash_115.py -v

verify.py checks the stored records and controls; --rebuild rebuilds the four bodies first. offline.log holds the
raw output of the sweep, the rebuild and the overlap check.
