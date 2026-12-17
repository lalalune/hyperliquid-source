# RE-015 node 115: name-gated replica-bucket lookup 0x154aa00 (relocation-qualified)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: constants (STATIC_CONFIG consumer census, issue 3909). Status: **relocation-qualified rebuild of one FDE**
(439/483 B raw-equal; the other 44 B lie inside the 11 relocation fields the harness linker emitted), registered as window
node115-constants-replica-bucket-lookup-154aa00 in research/byte-windows/fp-constants.json.

## Observed (verify.py, offline.log)

- FDE 0x154aa00..0x154abe3 (483 B). Before this packet, no registered window covered it.
- It forces STATIC_CONFIG (GOT 0x64e0918 -> 0x64f06c0, Once state +0x50, force vtable 0x6411220) and reads the AwsName byte at +0x48.
  The value 5 selects key 2, the value 18 (0x12) selects key 3, and anything else returns None (i64::MIN in word 0).
- It forces the api_secrets LazyLock (GOT 0x64e0b40 -> cell 0x64f0210, Once at +0x1c0, vtable 0x63fdb38 whose callbacks
  0x154d160/0x1543f50 are the initializer callbacks named in RE-015-replica-bucket-presence-115).
- It tests field 0 of the 448-byte payload (an Option tag dword == 1, then root and height). It searches a B-tree whose
  nodes have 24-byte values at +8, len at +0x112, one-byte keys at +0x114 and edges at +0x120, comparing keys with a
  three-way compare. On a hit it clones the String (jemalloc malloc via GOT, memcpy import, handle_error on failure).
- All 18 rip-relative and branch operands (11 relocated, 7 internal branches) are identified independently (records.json).
- The harness is linked with `-C link-arg=-Wl,--emit-relocs`; `verify.py --build` stores the function's 11 `.rela.text`
  records (GOTPCREL 9, PC32 2) in ours.json. `verify.py` checks that they are exactly the external operand fields and that
  every byte where ours.bin differs from the node lies inside one of them (`tools/byte_progress.compare`).

## Audit follow-up (2026-12-17)

The first version registered linked.bin as the window source: ours.bin with each operand field overwritten by the node's
own displacement. Those 44 bytes came from #115, not from a build, so the window was counted raw-equal at 483 B. linked.bin
is removed; the window now uses ours.bin with the relocation records (records.json pointer relocations), 439 B raw-equal.
Attribution stays constants: the STATIC_CONFIG force uses vtable 0x6411220, the constants-CGU copy
(RE-015-node115-static-config-force-instances).

## Rebuild (harness/, rustc 1.95.0, ThinLTO, jemalloc)

    pub fn replica_bucket() -> Option<String> {
        let key = match STATIC_CONFIG.aws_name { AwsName::NodeTestnet => BucketKey::Two, AwsName::Ee => BucketKey::Three, _ => return None };
        API_SECRETS.replica_buckets.as_ref()?.get(&key).cloned()
    }

The harness reuses the RE-015 cgu-order global_constants crate (AwsName discriminants 5 = NodeTestnet, 18 = Ee).
The first source shape tried compiled to the identical masked instruction stream.

## Inferred / not established

- The names BucketKey, ApiSecrets, API_SECRETS and replica_buckets are ours. The key type is a fieldless enum with derived
  Ord; a u8 key was not tested. Only field 0 (Option<BTreeMap<K, String>>) and the payload size (448 B, from the Once
  offset) of the api_secrets struct are constrained here. The rest of the stand-in struct is padding. The full layout is in
  RE-001-node115-foundation-settings.
- The meaning of keys 2/3 (replica bucket per chain name) follows the earlier RE-015-replica-bucket-presence-115
  and scratch-name-pair packets. It is not re-derived here.

## Reproduce

    python3 research/work-items/RE-015-node115-replica-bucket-lookup/verify.py --check
    python3 -m unittest tests.test_constants_replica_bucket_lookup_115
    with cargo +1.95.0 and the offline cache: verify.py --build
