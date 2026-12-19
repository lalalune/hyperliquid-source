"""What this packet compares: each probe function of the lk crate and the #115 reserve_rehash it reaches."""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LABEL = "sysroot hashbrown 0.16.1 RawTable::reserve_rehash, rustc-hash 2.x FxBuildHasher inlined"
# (probe function, #115 start, element layout as read from #115)
TARGETS = (
    ("2lk2a1", 0x1558050, "(&str, u32) key, 24-byte value without drop, 48-byte buckets"),
    ("2lk2a2", 0x15585C0, "((&str, u32), u8) key, 16-byte value without drop, 48-byte buckets"),
    ("2lk2a3", 0x1559270, "String key, 608-byte value with drop, 632-byte buckets"),
    ("2lk2a4", 0x1559E80, "{u64, (&str, u32)} key hashed id first, String value, 56-byte buckets"),
    ("2lk2a5", 0x155ABB0, "(&str, u32) key, 64-byte value with a String, 88-byte buckets"),
    ("2lk2a6", 0x155B160, "((&str, u32), u8) key, 56-byte value without drop, 88-byte buckets"),
)
