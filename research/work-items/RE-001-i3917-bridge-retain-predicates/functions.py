"""What this packet compares, and the destinations its operands may have in #115."""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A, L1 = "[u8; 20]", "l1-shared"
MARKS = {"deque": ("9vec_deque21VecDeque", "retain_mut17h"), "tree": ("map..ExtractIf", "4next17h"),
         "plain": ("9vec_deque21VecDeque", "6retain17h")}
FUNCTIONS = (
    ("drop_listed_rows", "deque", "orderbook", f"VecDeque<({A}, 88-byte row)>::retain_mut, !set.contains(k)",
     (0x24C08F0, 0x24C10A0, 0x57F0A90, 0x57F2020)),
    ("drop_listed_rows", "tree", "orderbook", f"BTreeMap<{A}, 88-byte row> ExtractIf::next, !set.contains(k)",
     (0x239C260, 0x239C580, 0x51506D0, 0x51509F0)),
    ("keep_listed_users", "deque", "bridge", f"VecDeque<({A}, 32 bytes)>::retain_mut, set.contains(k)",
     (0x24C26D0, 0x57F1080)),
    ("reset_amounts", "deque", "exchange", "VecDeque<48-byte row>::retain_mut, zero +0x18 and keep if +0x20 is nonzero",
     (0x24C0EE0, 0x57F0120)),
    ("drop_default_entries", "deque", L1, "VecDeque<(u64, 64 bytes)>::retain_mut, drop default user entries",
     (0x454F450,)),
    ("drop_listed_ids", "deque", "assets", "VecDeque<(u64, 16 bytes)>::retain_mut, !set.contains(k)", (0x454F190,)),
    ("drop_listed_ids", "tree", "assets", "BTreeMap<u64, 16 bytes> ExtractIf::next, !set.contains(k)", (0x3877D60,)),
    ("drop_listed_ids", "hook", "assets", "L1Map<u64, 16 bytes>::retain with the shrink below 32", (0x3CE8DF0,)),
    ("expire_into_set", "deque", "consensus", f"VecDeque<({A}, time)>::retain_mut, expired keys go to a set",
     (0x57F0840,)),
    ("expire_into_set", "tree", "consensus", f"BTreeMap<{A}, time> ExtractIf::next, expired keys go to a set",
     (0x5151060,)),
    ("expire_at", "deque", "staking", f"VecDeque<({A}, time)>::retain_mut, drop at cutoff >= time", (0x454EEB0,)),
    ("expire_at", "tree", "staking", f"BTreeMap<{A}, time> ExtractIf::next, drop at cutoff >= time", (0x38781C0,)),
    ("expire_after_300s", "deque", "staking", f"VecDeque<({A}, time)>::retain_mut, drop at now >= time + 300 s",
     (0x454F870,)),
    ("expire_after_300s", "tree", "staking", f"BTreeMap<{A}, time> ExtractIf::next, drop at now >= time + 300 s",
     (0x3878630,)),
    ("expire_by_closure", "plain", "abci", "VecDeque<(u64, time)>::retain calling an out-of-line deadline closure",
     (0x24C1690, 0x24C3A60, 0x57F14A0, 0x57F1690)),
    ("drop_listed_subscribers", "deque", "foundation",
     f"VecDeque<({A}, sender handle, u64)>::retain_mut, !set.contains(k)", (0x57F1880,)),
    ("drop_listed_subscribers", "tree", "foundation",
     f"BTreeMap<{A}, (sender handle, u64)> ExtractIf::next, !set.contains(k)", (0x5151E00,)),
    ("expire_pending", "deque", "consensus",
     "VecDeque<(u64, row with an L1Map and a time)>::retain_mut calling an out-of-line expiry closure", (0x57F1D60,)),
    ("expire_votes", "tree", "foundation",
     "BTreeMap<L1 vote action, tally> ExtractIf::next, drop done votes and votes 86400 s past their time",
     (0x3877970,)),    ("expire_votes", "hook", "foundation",
     "L1Map<ValidatorL1VoteAction, tally>::retain, rows of 0x130 bytes (no shrink), predicate with two captures",
     (0x3CEA030,)),
)
SLOTS = {"memcmp": "memcmp", "memcpy": "memcpy", "9panicking5panic": 0x1680E60, "16panic_in_cleanup": 0x1680CAB,
         "4Once4call": 0x5C87D50, "duration_from_seconds": 0x15ED960, "overflowing_add_signed": 0x162A9A0,
         "8add_days": 0x16290D0}
CALLS = {"_Unwind_Resume": (0x63F0A50,), "3ret10is_default": (0x448B970,), "3ret6insert": (0x51D3430,),
         "remove_kv_tracking": (0x1D615B0, 0x1D61970, 0x4D36D10, 0x4D30060, 0x35B5D10, 0x35B6600, 0x4D33520,
                                0x4D37710, 0x35B90C0),
         "10retain_mut17h": (0x454F190, 0x4550620), "9from_iter17h": (0x3DAC770,), "10dying_next17h": (0x390CF80,),
         "map..ExtractIf": (0x3877D60, 0x3877970),
         "drop_in_place$LT$ret..Tally$GT$": (0x3D0FFE0,), "vote_global..ValidatorL1VoteAction": (0x3D111D0,)}
ROW_DROP, TAIL_DROP = (0x24AA7F0, 0x24AA740, 0x57D7130, 0x57D71E0), (0x24AE9F0, 0x24AE980, 0x57DBD70, 0x57DBDE0)
CALLS |= {"drop_in_place$LT$$LP$$u5b$u8": ROW_DROP, "truncate..Dropper": TAIL_DROP}
CALLS |= {"VecDeque$LT$T$C$A$GT$6retain28_": (0x24A8510, 0x24A7EF0, 0x57D3EB0, 0x57D44D0),
          "L1Map$LT$K$C$V$GT$6retain28_": (0x57D4AF0,), "ret..Subscriber$RP$$u5d$": (0x57D8C40,),
          "ret..Pending$RP$$u5d$": (0x57D7420,)}
ARGS = 0x64F01C0
