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
REF = {"16from_sorted_iter": (0x51D1410,), "25insertion_sort_shift_left": (0x53F0D90,), "_Unwind_Resume": (0x63F0A50,)}
REF_SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x4F3A3E0}
QUAD = {"9bulk_push": (0x4CD1160,), "25insertion_sort_shift_left": (0x53F0BB0,), "_Unwind_Resume": (0x63F0A50,)}
QUAD_SLOTS = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30, "18handle_alloc_error": 0x141E251,
              "14driftsort_main": 0x4F3F270}
NREF = {"16from_sorted_iter": (0x51D17D0,), "25insertion_sort_shift_left": (0x53EBA00,), "_Unwind_Resume": (0x63F0A50,),
        "9from_iter": (0x5B94720,)}
NREF_SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x4F3C040, "memcpy": "memcpy"}
OID = {"16from_sorted_iter": (0x51D18C0,), "_Unwind_Resume": (0x63F0A50,)}
OID_SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x4F3B740, "memcpy": "memcpy"}
ROW_SLOTS = {"_rjem_malloc": 0x6355830, "_rjem_mallocx": 0x63577F0, "_rjem_sdallocx": 0x635DE30,
             "12handle_error": 0x141E264, "14driftsort_main": 0x4F3B740}
ADR = {"9bulk_push": (0x4CA9730,), "25insertion_sort_shift_left": (0x53E5830,), "_Unwind_Resume": (0x63F0A50,),
       "9from_iter": (0x5B9A180,)}
ADR_SLOTS = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30, "18handle_alloc_error": 0x141E251,
             "14driftsort_main": 0x36E2EB0}
PAIR = {"9from_iter": (0x3DB2850,), "16from_sorted_iter": (0x3900110,), "11insert_tail": (0x4363680,),
        "_Unwind_Resume": (0x63F0A50,)}
PAIR_SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x36EA2C0}
WIDE = {"9from_iter": (0x3DC77C0,), "16from_sorted_iter": (0x39002F0,), "_Unwind_Resume": (0x63F0A50,)}
WIDE_SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x3703D70, "memcpy": "memcpy"}
MAPPED = {"14extend_trusted": (0x37BF830,), "9bulk_push": (0x3595C90,), "25insertion_sort_shift_left": (0x436EBB0,),
          "_Unwind_Resume": (0x63F0A50,)}
MAPPED_SLOTS = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30, "18handle_alloc_error": 0x141E251,
                "12handle_error": 0x141E264, "14driftsort_main": 0x36FE7D0}
COPY = {"9bulk_push": (0x3595C90,), "25insertion_sort_shift_left": (0x436EBB0,), "_Unwind_Resume": (0x63F0A50,)}
COPY_SLOTS = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30, "18handle_alloc_error": 0x141E251,
              "12handle_error": 0x141E264, "13unwrap_failed": 0x1680C10, "14driftsort_main": 0x36F6870}
DEFICIT = {"14spec_from_iter": (0x3DAD900,), "27bulk_build_from_sorted_iter": (0x38FFFF0,),
           "11insert_tail": (0x4363500,), "_Unwind_Resume": (0x63F0A50,)}
DEFICIT_SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x3701FD0, "memcpy": "memcpy"}
FLAT = {"4next": (0x3D66A60,), "13drop_in_place": (0x3D8D720,), "21do_reserve_and_handle": (0x43BD910,),
        "_Unwind_Resume": (0x63F0A50,)}
FLAT_SLOTS = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30, "12handle_error": 0x141E264,
              "memcpy": "memcpy", "16panic_in_cleanup": 0x1680CAB}
TOKEN = {"14spec_from_iter": (0x3DC5DD0,), "27bulk_build_from_sorted_iter": (0x39003E0,), "_Unwind_Resume": (0x63F0A50,)}
TOKEN_SLOTS = {"_rjem_sdallocx": 0x635DE30, "14driftsort_main": 0x36F9560}
DEPENDENCIES = {"from_iter": "rust-alloc", "insertion_sort": "rust-core", "ref_from_iter": "rust-alloc",
                "quad_from_iter": "rust-alloc", "nref_from_iter": "rust-alloc",
                "oid_from_iter": "rust-alloc", "big_from_iter": "rust-alloc", "row_from_iter": "rust-alloc",
                "adr_from_iter": "rust-alloc", "pair_from_iter": "rust-alloc",
                "wide_from_iter": "rust-alloc", "mapped_from_iter": "rust-alloc",
                "copy_from_iter": "rust-alloc", "deficit_from_iter": "rust-alloc",
                "deficit_vec": "rust-alloc", "token_from_iter": "rust-alloc"}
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
    ("ref_from_iter", "refs", "foundation", "BTreeSet<&u64>::from_iter over an 80-byte iterator: collect, sort, bulk build",
     (0x5346DD0,), REF_SLOTS, REF | {"9from_iter": (0x5B89B80,)}),
    ("ref_from_iter", "refs", "foundation", "BTreeSet<&u64>::from_iter over an 80-byte iterator: collect, sort, bulk build",
     (0x5348E90,), REF_SLOTS, REF | {"9from_iter": (0x5B6FA00,)}),
    ("quad_from_iter", "quads", "node-runtime",
     "BTreeSet<[u8; 4]>::from_iter (big-endian byte order, as Ipv4Addr) over a 72-byte iterator: collect, sort, bulk build",
     (0x5346A40,), QUAD_SLOTS, QUAD | {"9from_iter": (0x5B8DAF0,)}),
    ("quad_from_iter", "quads", "node-runtime",
     "BTreeSet<[u8; 4]>::from_iter (big-endian byte order, as Ipv4Addr) over a 72-byte iterator: collect, sort, bulk build",
     (0x5349480,), QUAD_SLOTS, QUAD | {"9from_iter": (0x5B91E90,)}),
    ("nref_from_iter", "nrefs", "node-runtime",
     "BTreeSet<&u32>::from_iter over a 160-byte iterator: collect, sort, bulk build",
     (0x5345CA0,), NREF_SLOTS, NREF),
    ("oid_from_iter", "oids", "orderbook",
     "BTreeSet<u64>::from_iter over an 80-byte iterator: collect, inlined insertion sort, bulk build",
     (0x5346BE0, 0x5346FE0), OID_SLOTS, OID | {"9from_iter": (0x5B84420,)}),
    ("big_from_iter", "oids", "orderbook",
     "BTreeSet<u64>::from_iter over a 152-byte iterator: collect, inlined insertion sort, bulk build",
     (0x5346040, 0x53483D0), OID_SLOTS, OID | {"9from_iter": (0x5BA2D60, 0x5B712F0)}),
    ("row_from_iter", "oids", "orderbook",
     "BTreeSet<u64>::from_iter over the first u64 of 32-byte slice rows: collect, inlined insertion sort, bulk build",
     (0x5345A40,), ROW_SLOTS, OID),
    ("adr_from_iter", "addrs2", "node-runtime",
     "BTreeSet<[u8; 20]>::from_iter over a 96-byte iterator: collect, sort, inlined bulk build",
     (0x5346790,), ADR_SLOTS, ADR),
    ("pair_from_iter", "pairb", "foundation",
     "BTreeSet<(float key, [u8; 20])>::from_iter over a 72-byte iterator: collect, inlined insertion sort calling "
     "insert_tail, bulk build", (0x451F270,), PAIR_SLOTS, PAIR),
    ("wide_from_iter", "pairb", "risk",
     "BTreeSet<u64>::from_iter over a 144-byte iterator: collect, inlined insertion sort, bulk build",
     (0x451E590,), WIDE_SLOTS, WIDE),
    ("mapped_from_iter", "pairb", "foundation",
     "BTreeSet<[u8; 20]>::from_iter over a BTreeSet<[u8; 20]> iterator mapped by a closure: exact-size collect with "
     "the fold out of line, sort, inlined bulk build", (0x451F060,), MAPPED_SLOTS, MAPPED),
    ("copy_from_iter", "acopy", "exchange",
     "BTreeSet<[u8; 20]>::from_iter over iter().copied() of a BTreeSet<[u8; 20]>: exact-size collect with the fold "
     "inlined, sort, inlined bulk build", (0x451E1A0,), COPY_SLOTS, COPY),
    ("deficit_from_iter", "pairb", "assets",
     "BTreeSet<Deficit {user: [u8; 20], Option<u64>, i64}>::from_iter over an L1Map<User, Vec<Deficit>> flat_map: "
     "collect, inlined insertion sort calling insert_tail, bulk build", (0x451E9B0,), DEFICIT_SLOTS, DEFICIT),
    ("deficit_vec", "pairb", "assets",
     "Vec<Deficit>::from_iter (SpecFromIterNested) over the L1Map<User, Vec<Deficit>> flat_map, next and drop out of "
     "line", (0x3DAD900,), FLAT_SLOTS, FLAT),
    ("token_from_iter", "pairb", "assets",
     "BTreeSet<usize>::from_iter over (lo..hi).filter_map of spot quote tokens kept by is_other_quote: collect, "
     "inlined insertion sort, bulk build", (0x451EAE0,), TOKEN_SLOTS, TOKEN),
)
