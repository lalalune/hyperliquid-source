**Checked for each window.** The FDE extent, every byte outside relocation fields, and the data behind every data relocation (the 23-byte key `existing_token_balances` is a .rodata slice; the other two keys are immediates in the body). `offline.log` lists each field.

**Not checked.** Fields that refer to functions are recorded with the address the target selects there; their identity is not proved here. The callee of the TokenGenesis body (0x4131db0, rmp-serde `collect_seq` over the L1Map row iterator) is not part of this packet.

**Observed.** The rmp-serde writer is `Serializer<Vec<u8>>` owning its buffer: the body compares capacity at offset 0 with length at 0x10 and reads the struct-map flag at 0x1b. The struct has three fields written as `user_balances`, `existing_token_balances`, `blacklist_users`. The first two are a map that is either a `VecDeque` of pairs (capacity word not `i64::MIN`) or a `BTreeMap` (niche `i64::MIN`); row strides are 32 bytes for `(User, Wei)` and 16 bytes for `(Token, Wei)`. Both representations are written through a single `collect_seq` over an iterator enum. The third field is a `BTreeSet<User>`.

**Inferred.** `L1Map::serialize` is marked `#[inline]`; without it the rebuilt body is 1004 bytes and does not match (trial not logged here). The type names `TokenGenesis`, `L1Map`, `User`, `Token`, `Wei` follow the deserializer reconstructions already in the repository (src/node115-alt-trading-action-deserialize); the address and wei layouts are our models.

**Negative result.** The twin at 0x2759150 (same length and shape) is not matched by this build: `twin.py` shows 4 differing bytes, two `cmp byte [r15+0x1b], 0` / `je` where the target has `cmp ..., 1` / `jne`, at the struct-map checks of the first two fields. It stays unregistered. Codegen units 256, `#[inline(always)]`, a swapped variant order and a zero-sized `Cell` field gave the same 4 bytes; those trials are not logged in this packet.

**Also matched.** serde_json `Compound<&mut Vec<u8>, PrettyFormatter>::serialize_key::<str>` at 0x1742e90, a dependency instance (vendored-crates) registered under foundation.
