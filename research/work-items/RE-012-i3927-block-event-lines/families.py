"""Addresses of the eight auxiliary event families in the #115 ELF."""
from typing import NamedTuple


class Family(NamedTuple):
    name: str
    stream: str
    width: int
    # The direct event, single header and batch header.
    records: tuple
    puts: tuple
    rolling: tuple
    # The single and repeated events helpers.
    entries: tuple
    producer: int
    # Two calls from the producer and one from the block drain.
    sites: tuple


DRAIN = 0x51FD0D0
FAMILIES = (
    Family("trade", "node_trades", 232,
           (0x51CB3E0, 0x51CD980, 0x51CD830), (0x50E6B30, 0x50E77E0, 0x50E6150),
           (0x4E3B100, 0x4E3A5C0, 0x4E3CF00), (0x5079490, 0x5095D50),
           0x51CAE90, (0x51CAFAF, 0x51CB217, 0x51FD332)),
    Family("fill", "node_fills", 320,
           (0x514C900, 0x51CDDA0, 0x51CDF00), (0x50E5300, 0x50E1720, 0x50E7B00),
           (0x4E39A80, 0x4E3C780, 0x4E3AD40), (0x50785C0, 0x5078C20),
           0x51CAB10, (0x51CABB3, 0x51CADE2, 0x51FD5D0)),
    Family("order", "node_raw_book_diffs", 88,
           (0x51CCFC0, 0x51CE050, 0x51CD440), (0x50E0430, 0x50E7650, 0x50E18B0),
           (0x4E3BC40, 0x4E3B2E0, 0x4E3A3E0), (0x507AA40, 0x5099CD0),
           0x51CA170, (0x51CA239, 0x51CA46D, 0x51FD894)),
    Family("twap", "node_twap_statuses", 168,
           (0x51CCB60, 0x51CE6F0, 0x51CD6E0), (0x50E1A40, 0x50E1BD0, 0x50E3110),
           (0x4E3C960, 0x4E3B4C0, 0x4E3D0E0), (0x506CE00, 0x509A850),
           0x51CE9B0, (0x51CEB6E, 0x51CED91, 0x51FDB2A)),
    Family("state", "node_order_statuses", 296,
           (0x51CCE30, 0x51CE850, 0x51CE300), (0x50E2DF0, 0x50DFD60, 0x50E69A0),
           (0x4E3A200, 0x4E3CD20, 0x4E398A0), (0x507DDA0, 0x506FF00),
           0x51CA7D0, (0x51CA86B, 0x51CAA70, 0x51FDDD6)),
    Family("block", "misc_events", 248,
           (0x51CB290, 0x51CE1A0, 0x51CD590), (0x50E24F0, 0x50E1D60, 0x50E91B0),
           (0x4E3C5A0, 0x4E3BE20, 0x4E3D4A0), (0x50937F0, 0x509E370),
           0x51CA4E0, (0x51CA578, 0x51CA755, 0x51FE093)),
    Family("oracle", "hip3_oracle_updates", 200,
           (0x51CCCC0, 0x51CDAE0, 0x51CE450), (0x50E4F20, 0x50E46D0, 0x50E7970),
           (0x4E3CB40, 0x4E3B6A0, 0x4E3C3C0), (0x507B740, 0x506F0E0),
           0x51FB4A0, (0x51FBA5D, 0x51FBC4D, 0x51FE311)),
    Family("evm", "system_and_core_writer_actions", 304,
           (0x51CD2E0, 0x51CDC40, 0x51CE5A0), (0x50E2680, 0x50E2810, 0x50E6CC0),
           (0x4E3AF20, 0x4E3C000, 0x4E39C60), (0x506D910, 0x50714D0),
           0x51FCD30, (0x51FCE65, 0x51FD04A, 0x51FE591)),
)

NEW = (0x50785C0, 0x5078C20, 0x5081BD0, 0x508A990, 0x5093590, 0x51CB5C0, 0x5A0F610)
MODES = ("line", "single", "batch")
PAIRED = 0x50E5300
PUTS = {p:t for f in FAMILIES for p, t in zip(f.puts, f.records, strict=True)}
ROLLS = {w:p for f in FAMILIES for w, p in zip(f.rolling, f.puts, strict=True)}
WRITERS = {**PUTS, **ROLLS}
