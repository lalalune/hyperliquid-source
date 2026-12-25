"""Type-10 (double) parse/emit for the two OptionTypeInfo map models.

Kind 10 serializes through the C "%f" conversion (0x60ba600 dispatch,
modelled in serializer_115; the options dump prints these same ratio
fields with %f). Both map models emitted Python str/repr spellings
instead. Parsing is the stod at 0x61d1e30, which has no finite check.
"""

import math
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import optiontypeinfo_maps_115 as opt
from tools.cfoptions_maps_115 import parse_section, serialize_section

NEG_NAN = struct.unpack("<d", struct.pack("<Q", 0xFFF8000000000000))[0]


def test_cfoptions_double_emits_percent_f():
    text = serialize_section(
        "MutableCFOptions",
        {"memtable_prefix_bloom_size_ratio": 0.1,
         "max_bytes_for_level_multiplier": 1e20})
    assert text == (
        "max_bytes_for_level_multiplier=100000000000000000000.000000\n"
        "memtable_prefix_bloom_size_ratio=0.100000\n")
    values, ignored = parse_section("MutableCFOptions", text)
    assert ignored == []
    assert values["memtable_prefix_bloom_size_ratio"] == 0.1


def test_cfoptions_double_nan_sign_and_refusals():
    assert serialize_section(
        "MutableCFOptions",
        {"memtable_prefix_bloom_size_ratio": NEG_NAN}) == \
        "memtable_prefix_bloom_size_ratio=-nan\n"
    assert serialize_section(
        "MutableCFOptions",
        {"memtable_prefix_bloom_size_ratio": float("inf")}) == \
        "memtable_prefix_bloom_size_ratio=inf\n"
    for bad in (True, "0.1", None, 10 ** 400):
        with pytest.raises(ValueError, match="bad type 10"):
            serialize_section(
                "MutableCFOptions",
                {"memtable_prefix_bloom_size_ratio": bad})


def test_optiontypeinfo_double_parse_is_stod():
    assert opt._parse_scalar(10, "1.5") == 1.5
    assert opt._parse_scalar(10, "-2e3") == -2000.0
    assert math.isnan(opt._parse_scalar(10, "nan"))
    assert opt._parse_scalar(10, "-inf") == -math.inf
    assert opt._parse_scalar(10, " 1.5x") == 1.5
    for raw in ("1e999", "", "x", 1.5, None):
        with pytest.raises(ValueError, match="bad type 10"):
            opt._parse_scalar(10, raw)
    assert math.isfinite(opt._parse_scalar(10, ".25"))
