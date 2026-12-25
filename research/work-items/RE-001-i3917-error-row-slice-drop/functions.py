"""What this packet compares.

Each function: (probe symbol, crate, component, label, #115 starts, GOT slot values, direct callees).
"""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNCTIONS = [
    ("drop_vecs", "node115_error_drop", "action-wire",
     "drop_in_place::<[Vec<Option<Error>>]>, 112-byte error rows (u16 tag, empty row = niche 0x1a2) [stand-in names]",
     (0x36D3E10,),
     {"_rjem_sdallocx": 0x635DE30, "panic_in_cleanup": 0x1680CAB},
     {"drop_in_place$LT$node115_error_drop..Error$GT$": (0x3D8D370,),
      "drop_in_place$LT$alloc..vec..Vec$LT$core..option..Option$LT$node115_error_drop..Error": (0x36CF2F0,),
      "_Unwind_Resume": (0x63F0A50,)}),
    ("drop_job", "node115_error_drop", "action-wire",
     "drop_in_place::<JobResult<CollectResult<Vec<Option<Error>>>>>, rayon job result of 112-byte error-row vectors [stand-in names]",
     (0x36D5B50,),
     {"_rjem_sdallocx": 0x635DE30, "panic_in_cleanup": 0x1680CAB},
     {"drop_in_place$LT$node115_error_drop..Error$GT$": (0x3D8D370,),
      "drop_in_place$LT$alloc..vec..Vec$LT$core..option..Option$LT$node115_error_drop..Error": (0x36CF2F0,),
      "_Unwind_Resume": (0x63F0A50,)}),
    ("reply", "node115_error_drop", "action-wire",
     "order status result to reply status: Ok variants copied, Err(e) -> Error(describe(&e, flag)), 112-byte error [stand-in names]",
     (0x420CA80,),
     {"panic_in_cleanup": 0x1680CAB},
     {"describe": (0x46DE430,),
      "drop_in_place$LT$node115_error_drop..Error$GT$": (0x42320D0,),
      "_Unwind_Resume": (0x63F0A50,)}),
]
DEPENDENCIES = dict(drop_job="rust-core")
