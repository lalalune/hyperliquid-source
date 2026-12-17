"""What this packet compares, and the destinations its operands may have in #115."""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KEY = "16-byte enum key"
FUNCTIONS = (
    ("from_iter", "action-dispatch", f"BTreeSet<{KEY}>::from_iter: collect, sort, bulk build",
     (0x5345600, 0x5346320, 0x5346940, 0x5346EE0, 0x5347370, 0x5347860, 0x5347CE0, 0x53482D0)),
    ("insertion_sort", "action-dispatch",
     f"insertion_sort_shift_left for {KEY} with offset 1 and the comparator folded in", (0x53E8770,)),
)
SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x36EF540}
CALLS = {"16from_sorted_iter": (0x51D15F0,), "25insertion_sort_shift_left": (0x53E8770,),
         "_Unwind_Resume": (0x63F0A50,),
         "9from_iter": (0x5B9C710, 0x5B8D520, 0x5B85400, 0x5B73F30, 0x5B7D530, 0x5B96100, 0x5B73840, 0x5B77870)}
