# RE-011: node 115 0x43c8b20, HyperEVM EvmDb::block_hash_ref (1 FDE, 920 bytes)

- Component: evm (issue 3918). Target: Linux x86-64 hl-node 115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Unrebased ELF VAs. Static analysis only.
- Claim: **matches outside relocation fields**. 0x43c8b20..0x43c8eb8 is one complete .eh_frame FDE. The rebuilt body has
  the same 920 bytes; 881 are raw-equal and the other 39 lie in the ten relocation fields (offline.log). No gate changes.

## Observations (offline.log, records.json)

- Signature: sret B256 out (rdi), &EvmDb (rsi), block number u64 (rdx). The key is U256::from(number) on the stack.
- The map at EvmDb+0x1b20 is an enum whose niche is the first word: i64::MIN selects the BTreeMap arm (root at +0x1b28,
  height at +0x1b30, search_tree call 0x35bf5a0, value = node + 0x160 + 32*idx); any other value is a VecDeque of 64-byte
  (U256, B256) rows (binary_search_by call 0x4559810, then get(i) with the ring wrap, value at row+0x20).
- On a miss: u64 to_string inlined (digit-pair table 0x46ea12), a String allocation through the _rjem_malloc GOT slot,
  then alloy keccak256 with the keccak-asm backend inlined (136-byte block buffer, 0x01 / 0x80 padding,
  KECCAK_ASM_SHA3_absorb 0x633a380 and KECCAK_ASM_SHA3_squeeze 0x633a460 through GOT slots), the hash copied to the
  return slot, then the String freed (_rjem_sdallocx).
- In #115 both search functions have this function as their only caller and are still calls.

## Source (harness/)

rustc 1.95.0, opt-level 3, overflow-checks, thin LTO, codegen-units 16 set explicitly for the harness crate;
alloy-primitives 1.7.3 (std, asm-keccak), keccak-asm 0.1.6 (sha3-asm 0.1.9), tikv-jemallocator 0.6.0 (Cargo.lock).
verify.py builds with cargo rustc -- -C save-temps and reads the post-LTO objects. The function is

    if let Some(h) = db.block_hashes.get(&U256::from(number)) {
        return Ok(*h);
    }
    let s = number.to_string();
    let hash = keccak256(&s);
    Ok(hash)

with L1Map { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) } and an inline(always) L1Map::get. Six user_* and two
other_* company functions give the generic instantiations extra callers; they are build devices.

Build-setting observation (offline.log, negative result): removing the explicit codegen-units = 16 for the harness crate
gives a 1,058-byte body instead of 920.

Inference from scratch builds during this work (not reproduced here): the String must be a named local that outlives
the hash (so the hash is copied out before the free), and keccak256 must take a reference (by value the call is
outlined). alloy-primitives 1.6.1 gives the same instruction stream; 1.5.2 outlines keccak256.

## Unknowns

- The node's names for the map type and method; the label uses the revm DatabaseRef name.
- alloy-primitives 1.6.1 or 1.7.3 (both fit this body; versions.tsv lists both).

## Verify

```sh
(cd research/work-items/RE-011-node115-evm-block-hash-43c8b20 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-node115-evm-block-hash-43c8b20/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-node115-evm-block-hash-43c8b20/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_evm_block_hash_43c8b20_115 -v
```
