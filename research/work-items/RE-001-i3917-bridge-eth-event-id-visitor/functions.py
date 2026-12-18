"""What this packet compares, and the destinations its operands may have in #115.

Keys match a part of the source symbol; every operand must match exactly one key. Direct callees and data
pointers are listed per #115 copy, in the order of STARTS.
"""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LABEL = "EthEventId serde visit_seq over rmp_serde: 5 fields, H256 through impl-serde"
STARTS = (0x1802900, 0x2F86DD0, 0x47D9C10)
CALLS = {"14invalid_length": (0x17FBB40, 0x2F7FE90, 0x47D2D20),
         "EthEventKind$GT$11deserialize": (0x291F2E0, 0x44D3080, 0x5AFC210),
         "7Visitor8visit_u8": (0x2650DC0, 0x3EE98D0, 0x4E1FF60)}
SLOTS = {"panic_const_add_overflow": 0x1681DA0}
FMT = {"Expected$GT$3fmt": 0x5C4F180}
