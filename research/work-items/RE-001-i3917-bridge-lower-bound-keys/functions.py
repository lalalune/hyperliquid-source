"""What this packet compares.

Each function: (probe marker, crate, component, label, #115 starts, GOT slot values, direct callees). The marker
names the probe function whose call tree holds the compared `lower_bound` instance.
"""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNCTIONS = [
    ("retain_k8", "probe", "foundation",
     "btree NodeRef::lower_bound, 1-byte fieldless-enum key, 24-byte value [stand-in types]", (0x35C0BD0,), dict(), dict()),
    ("retain_k16", "probe", "foundation",
     "btree NodeRef::lower_bound, 1-byte niche-enum key (16 variants, variant 15 holds an 8-value enum), "
     "24-byte value [stand-in types]", (0x35C0F20,), dict(), dict()),
    ("retain_time", "probe", "abci",
     "btree NodeRef::lower_bound, 12-byte (i32, u32, u32) time key, 24-byte value [stand-in types]",
     (0x35C0A10,), dict(), dict()),
    ("retain_ip", "probe", "node-runtime",
     "btree NodeRef::lower_bound, BTreeSet of 4-byte address references (&Ipv4Addr) [stand-in types]",
     (0x4D38E70,), dict(), dict()),
]
DEPENDENCIES = dict((f[0], "rust-alloc") for f in FUNCTIONS)
