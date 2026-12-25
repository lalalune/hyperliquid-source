"""What this packet compares: each probe function of the lk crate and the #115 reserve_rehash it reaches."""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LABEL = "sysroot hashbrown 0.16.1 RawTable::reserve_rehash, rustc-hash 2.x FxBuildHasher inlined"
# (probe function, #115 start, element layout as read from #115)
TARGETS = (
    ("2lk2a7", 0x1556CB0, "(&str, u32) key, 56-byte value with a String, 80-byte buckets"),
)
