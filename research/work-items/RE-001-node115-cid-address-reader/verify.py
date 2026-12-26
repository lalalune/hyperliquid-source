"""Re-read the address reader's unwind extent, branch operands, callers and data from #115."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va, relative_relocations, rip_target

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
READER = 0x150D640
ITERATOR = 0x5C4DAB0
PREFIX = 0x9400AC
CID_ADDRESSES = {
    0x154D3FA: 0x466EAB, 0x154D4F0: 0x466EE3, 0x154D73F: 0x466F1B, 0x154D836: 0x466F51,
}
CHECKS = {
    "prefix": (0x150D667, "81ff30780000"),
    "width": (0x150D675, "4883f828"),
    "padding": (0x150D6A3, "83fe30"),
    "require_more": (0x150D7BC, "83f803747b"),
    "require_byte": (0x150D7E0, "83f8020f85fe000000"),
    "write_byte": (0x150D7E9, "4288542c1049ffc5"),
    "count": (0x150D7F1, "4983fd1475b9"),
    "require_end": (0x150D807, "837c242803752e"),
    "success_tag": (0x150D834, "c60300"),
    "error_tag": (0x150D929, "c60301"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def relative_edge(image, links, site, opcode, slot, target):
    actual = rip_target(image, site, bytes.fromhex(opcode), len(bytes.fromhex(opcode)) + 4)
    require(actual == slot and links.get(actual) == target, f"binding at {site:#x}")
    return [hex(site), hex(actual), hex(target)]


EXPECTED_DIFFERENTIAL_LOG_EXACT = ['50876 comparisons, 1642 accepted, 49234 rejected', 'corruption control caught: padding', 'corruption control caught: prefix', 'corruption control caught: order']

def differential_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DIFFERENTIAL_LOG_EXACT else 'differential.log'

EXPECTED_COMPARE_RS_EXACT = ["// Offline differential against the published iterator identified at the reader's GOT slot.", 'use address_text::parse_address20;', 'use rustc_hex::FromHexIter;', '', 'fn reference(input: &str) -> Option<[u8; 20]> {', '    let body = input.strip_prefix("0x").unwrap_or(input);', '    let limit = body.len().checked_sub(40)?;', "    if !body.get(..limit)?.chars().all(|ch| ch == '0') {", '        return None;', '    }', '    let suffix = body.get(limit..)?;', '    let mut iter = FromHexIter::new(suffix.strip_prefix("0x").unwrap_or(suffix));', '    let mut value = [0; 20];', '    for slot in &mut value {', '        *slot = iter.next()?.ok()?;', '    }', '    iter.next().is_none().then_some(value)', '}', '', 'fn main() {', '    let mut cases = 0;', '    let mut accepted = 0;', '    let mut check = |input: &str| {', '        let expected = reference(input);', '        assert_eq!(parse_address20(input).ok(), expected, "{input:?}");', '        cases += 1;', '        accepted += usize::from(expected.is_some());', '    };', '    for at in [0, 18, 38] {', '        for a in 0..=127u8 {', '            for b in 0..=127u8 {', "                let mut body = [b'0'; 40];", '                body[at..at + 2].copy_from_slice(&[a, b]);', '                check(std::str::from_utf8(&body).unwrap());', '            }', '        }', '    }', '    let digits = "98c7a6b5D4E3F201".repeat(4);', '    for form in ["", "0x", "0X", "0x0x"] {', '        for fill in ["", "0", "00", "00001", "01000", " "] {', '            for len in 0..=digits.len() {', '                check(&format!("{form}{fill}{}", &digits[..len]));', '            }', '        }', '    }', '    for n in 0..=40 {', '        let input = "a".repeat(n) + &"F".repeat(40 - n);', '        for prefix in ["", "0x", "000", "0x000"] {', '            check(&format!("{prefix}{input}"));', '        }', '    }', '    println!(', '        "{cases} comparisons, {accepted} accepted, {} rejected",', '        cases - accepted', '    );', '}']

def compare_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_COMPARE_RS_EXACT else 'compare.rs'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if differential_log_exact_mismatch(open(_exact_dir / 'differential.log').read().splitlines()):
        raise AssertionError('differential.log exact mismatch')
    if compare_rs_exact_mismatch(open(_exact_dir / 'compare.rs').read().splitlines()):
        raise AssertionError('compare.rs exact mismatch')
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(image).hexdigest() == DIGEST, "node #115 digest")
    sections, index = unwind_index(image)
    _, frames = eh_frame_records(image, sections)
    frame_map = {row["fde"]: row for row in frames}
    windows = {}
    for name, start, end in [("reader", READER, 0x150D941), ("iterator", ITERATOR, 0x5C4DE69)]:
        entry, = (row for row in index if row["start"] == start)
        frame = frame_map[entry["fde"]]
        require((frame["start"], frame["end"]) == (start, end), name)
        windows[name] = dict(start=hex(start), end=hex(end), fde=hex(frame["fde"]),
                             sha256=hashlib.sha256(read_va(image, start, end - start)).hexdigest())
    registry = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
    vendor, = (r for r in registry if r["id"] == "node115-ovf-vendor-5c4dab0")
    require(vendor["target_body_sha256"] == windows["iterator"]["sha256"], "registered iterator")
    links = relative_relocations(image)
    callers = [relative_edge(image, links, site, "ff15", 0x64E0B88, READER)
               for site in (0x155CDC2, 0x5654942, 0x5654AB1)]
    iterator = [relative_edge(image, links, site, op, 0x64E0B90, ITERATOR)
                for site, op in ((0x150D7A2, "488b2d"), (0x150D801, "ff15"))]
    fields = {}
    for name, (site, expected) in CHECKS.items():
        actual = read_va(image, site, len(expected) // 2)
        require(actual.hex() == expected, name)
        fields[name] = [hex(site), actual.hex()]
    require(rip_target(image, 0x150D73C, b"\x66\x39\x05", 7) == PREFIX
            and read_va(image, PREFIX, 2) == b"0x", "inner prefix")
    literals = {}
    for site, va in CID_ADDRESSES.items():
        insn = read_va(image, site, 7)
        require(insn[:2] == b"\x48\x8d" and (insn[2] & 0xc7) == 5
                and rip_target(image, site, insn[:3], 7) == va, "CID address")
        text = read_va(image, va, 42).decode("ascii")
        require(text.startswith("0x") and len(bytes.fromhex(text[2:])) == 20, "CID literal")
        literals[hex(site)] = [hex(va), text, bytes.fromhex(text[2:]).hex()]
    print(json.dumps(dict(node115_sha256=DIGEST, indexed_ranges=windows, caller_edges=callers,
                          iterator_edges=iterator, fields=fields, embedded_cids=literals),
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
