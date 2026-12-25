"""What this packet compares, and the destinations its operands may have in #115.

Keys match a part of the source symbol; every operand must match exactly one key. Direct callees and data
pointers are listed per #115 copy, in the order of STARTS.
"""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LABEL = "ValidatorConfig serde visit_seq over a byte SeqDeserializer: key H256 through impl-serde, SentryIps"
STARTS = (0x1835D70,)
CALLS = {"14invalid_length": (0x17FBB40,),
         "next_element_seed": (0x233D5B0,),
         "7Visitor8visit_u8": (0x2650DC0,)}
SLOTS = {"panic_const_add_overflow": 0x1681DA0}
FMT = {"Expected$GT$3fmt": 0x5C4F180}
