"""What this packet compares, and the destinations its operands may have in #115.

Each function: (name, crate, component, label, #115 starts, GOT slot values, direct callees). Keys match a part of
the source symbol; every operand must match exactly one key.
"""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KEY = "16-byte enum key"
COLLECT = {"16from_sorted_iter": (0x51D15F0,), "25insertion_sort_shift_left": (0x53E8770,),
           "_Unwind_Resume": (0x63F0A50,),
           "9from_iter": (0x5B9C710, 0x5B8D520, 0x5B85400, 0x5B73F30, 0x5B7D530, 0x5B96100, 0x5B73840, 0x5B77870)}
ADDRESS = {"9from_iter": None, "16from_sorted_iter": (0x3595C90,), "25insertion_sort_shift_left": (0x436EBB0,),
           "_Unwind_Resume": (0x63F0A50,)}
ADDRESS_SLOTS = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30, "18handle_alloc_error": 0x141E251,
                 "14driftsort_main": 0x36FE7D0}
DEPENDENCIES = {"from_iter": "rust-alloc", "insertion_sort": "rust-core"}
FUNCTIONS = (
    ("from_iter", "sets", "foundation", f"BTreeSet<{KEY}>::from_iter: collect, sort, bulk build",
     (0x5345600, 0x5346320, 0x5346940, 0x5346EE0, 0x5347370, 0x5347860, 0x5347CE0, 0x53482D0),
     {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x36EF540}, COLLECT),
    ("insertion_sort", "sets", "foundation",
     f"insertion_sort_shift_left for {KEY} with offset 1 and the comparator folded in", (0x53E8770,), {}, {}),
    ("address_from_iter", "addrs", "node-runtime", "BTreeSet<[u8; 20]>::from_iter: collect, sort, bulk build",
     (0x451D490,), ADDRESS_SLOTS, ADDRESS | {"9from_iter": (0x3DCDED0,)}),
    ("address_from_iter", "addrs", "l1-shared", "BTreeSet<[u8; 20]>::from_iter: collect, sort, bulk build",
     (0x451D7F0,), ADDRESS_SLOTS, ADDRESS | {"9from_iter": (0x3DBB170,)}),
)
