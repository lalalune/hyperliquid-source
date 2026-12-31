"""Static regression: the uppercase hex arm in parse_number_text is dead.

The input is lowercased before digit matching, so no byte reaching the
digit match can be in b'A'..=b'F'. The fix removes that unreachable arm;
behaviour for every input is unchanged (uppercase hex already parses via
the lowercase arm after to_lowercase).
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "node115-block-number-text" / "src" / "lib.rs"


def test_no_unreachable_uppercase_hex_arm():
    text = SOURCE.read_text()
    assert "to_lowercase()" in text
    assert not re.search(r"b'A'\.\.=b'F'", text), (
        "uppercase hex arm is unreachable after to_lowercase()"
    )
    # The live arms must stay.
    assert "b'0'..=b'9'" in text
    assert "b'a'..=b'f'" in text


if __name__ == "__main__":
    test_no_unreachable_uppercase_hex_arm()
    print("ok")
