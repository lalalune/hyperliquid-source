"""Bind inline cleanup and result stores to the corresponding outlined drops."""
import csv
import hashlib
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections



EXPECTED_OFFLINE_EXACT = ['caller 0x2c31c70 drop 0x2c92f40', '0x2c32449 e8b27be5ff4189c50fb78424f00000000fb7c84180fd110f85f4000000', '0x2c32466 440fb6ac24f20000000f108424f30000000f298424000300000f108424030100000f298424100300000f108424130100000f298424200300000f108424230100000f298424300300000f108424330100000f298424400300000f108424430100000f29842450030000660f10842450010000660f1184245d03000081f9a40100000f84990000000f1084245d030000410f1147600f28842450030000410f1147530f28842440030000410f114743660f28842400030000660f288c2410030000660f28942420030000660f289c243003000066410f115f3366410f11572366410f114f1366410f1147036641890745886f02eb36', '0x2c3255a 81f9a3010000742481f9a2010000750f488dbc24f8000000e8b9700500eb0d488dbc24f0000000e87a29060045886f026641c707a3014c89f8', '0x2c325f1 488dbc24f0000000e842090600', '0x2c92f40 0fb7073da301000074103da2010000750a4883c708e9d666ffffc3e9a01f0000', 'caller 0x5573d40 drop 0x562da70', '0x55744c5 e886db02004189c50fb78424f00000000fb7c84180fd110f85f4000000', '0x55744e2 440fb6ac24f20000000f108424f30000000f298424f00100000f108424030100000f298424000200000f108424130100000f298424100200000f108424230100000f298424200200000f108424330100000f298424300200000f108424430100000f29842440020000660f10842450010000660f1184244d02000081f9a40100000f84990000000f1084244d020000410f1147600f28842440020000410f1147530f28842430020000410f114743660f288424f0010000660f288c2400020000660f28942410020000660f289c242002000066410f115f3366410f11572366410f114f1366410f1147036641890745886f02eb36', '0x55745d6 81f9a3010000742481f9a2010000750f488dbc24f8000000e89d100b00eb0d488dbc24f0000000e8feb90b0045886f026641c707a3014c89f8', '0x557466d 488dbc24f0000000e8f6930b00', '0x562da70 0fb7073da301000074103da2010000750a4883c708e9067cffffc3e970250000', 'caller 0x55746e0 drop 0x562da70', '0x5574e65 e876cf02004189c50fb78424f00000000fb7c84180fd110f85f4000000', '0x5574e82 440fb6ac24f20000000f108424f30000000f298424f00100000f108424030100000f298424000200000f108424130100000f298424100200000f108424230100000f298424200200000f108424330100000f298424300200000f108424430100000f29842440020000660f10842450010000660f1184244d02000081f9a40100000f84990000000f1084244d020000410f1147600f28842440020000410f1147530f28842430020000410f114743660f288424f0010000660f288c2400020000660f28942410020000660f289c242002000066410f115f3366410f11572366410f114f1366410f1147036641890745886f02eb36', '0x5574f76 81f9a3010000742481f9a2010000750f488dbc24f8000000e8fd060b00eb0d488dbc24f0000000e85eb00b0045886f026641c707a3014c89f8', '0x557500d 488dbc24f0000000e8568a0b00', '0x562da70 0fb7073da301000074103da2010000750a4883c708e9067cffffc3e970250000', 'rejected mutations 1125']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

EXPECTED_MODEL_EXACT = ['// Static result of the selected branch, assuming the cleanup call returns.', '#[derive(Debug, PartialEq)]', 'enum Cleanup {', '    Skip,', '    Payload,', '    Whole,', '}', '', 'fn inline(status: u8, tag: u16) -> Option<(Cleanup, [u8; 3])> {', '    if status == 0x11 {', '        return None; // sibling path outside this model', '    }', '    let action = match tag {', '        419 => Cleanup::Skip,', '        418 => Cleanup::Payload,', '        _ => Cleanup::Whole,', '    };', '    Some((action, [0xa3, 1, status]))', '}', '', '#[test]', 'fn compare_with_outlined_argument_offsets() {', '    for tag in 0..=u16::MAX {', '        let offset = if tag == 419 {', '            None', '        } else if tag == 418 {', '            Some(8)', '        } else {', '            Some(0)', '        };', '        let (action, _) = inline(0, tag).unwrap();', '        let argument = match action {', '            Cleanup::Skip => None,', '            Cleanup::Payload => Some(0xf8),', '            Cleanup::Whole => Some(0xf0),', '        };', '        assert_eq!(argument, offset.map(|n| 0xf0 + n));', '    }', '    for status in 0..=u8::MAX {', '        for tag in [0, 417, 418, 419, 420, u16::MAX] {', '            match inline(status, tag) {', '                None => assert_eq!(status, 17),', '                Some((_, bytes)) => {', '                    assert_ne!(status, 17);', '                    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 419);', '                    assert_eq!(bytes[2], status);', '                }', '            }', '        }', '    }', '}', '', '// The status-17 branch uses the third input byte rather than the status.', '// Return the number of defined output bytes, leaving the rest untouched.', 'fn forward(input: &[u8; 112], output: &mut [u8; 112]) -> usize {', '    let tag = u16::from_le_bytes([input[0], input[1]]);', '    if tag == 420 {', '        output[2] = input[2];', '        output[..2].copy_from_slice(&419u16.to_le_bytes());', '        return 3;', '    }', '    output.copy_from_slice(input);', '    112', '}', '', '#[test]', 'fn staged_offsets_cover_exactly_the_forwarded_tail() {', '    for tag in [0u16, 417, 418, 419, 420, 421, u16::MAX] {', '        let mut input = std::array::from_fn(|i| i as u8);', '        input[..2].copy_from_slice(&tag.to_le_bytes());', '        let mut model = [0xcd; 112];', '        let count = forward(&input, &mut model);', '        let mut staged = [0; 109];', '        for i in [0, 16, 32, 48, 64, 80, 93] {', '            staged[i..i + 16].copy_from_slice(&input[i + 3..i + 19]);', '        }', '        let mut result = [0xcd; 112];', '        result[2] = input[2];', '        if tag == 420 {', '            result[..2].copy_from_slice(&419u16.to_le_bytes());', '            assert_eq!(count, 3);', '        } else {', '            result[..2].copy_from_slice(&input[..2]);', '            for i in [93, 80, 64, 48, 32, 16, 0] {', '                result[i + 3..i + 19].copy_from_slice(&staged[i..i + 16]);', '            }', '            assert_eq!(count, 112);', '        }', '        assert_eq!(result, model);', '    }', '}']

def model_exact_mismatch(value):
    return None if list(value) == EXPECTED_MODEL_EXACT else 'model.rs'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')
    if model_exact_mismatch((_packet / 'model.rs').read_text().splitlines()):
        raise SystemExit('model.rs exact mismatch')
_exact_packet_check()

def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


elf = Path("artifacts/node/115/hl-node").read_bytes()
fde = Path("work/index/node-115-fde.tsv").read_bytes()
check(sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
check(sha(fde) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "index")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
shift = sec[".text"]["offset"] - sec[".text"]["address"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Caller, inline comparison, status producer, outlined drop, payload, other.
CASES = (
    (0x2c31c70, 0x2c3255a, 0x2a8a000, 0x2c92f40, 0x2c89630, 0x2c94f00),
    (0x5573d40, 0x55745d6, 0x55a2050, 0x562da70, 0x5625690, 0x5630000),
    (0x55746e0, 0x5574f76, 0x55a1de0, 0x562da70, 0x5625690, 0x5630000),
)


def verify_block(start, raw, expected):
    decoded = list(decoder.disasm(raw, start))
    actual = [(i.mnemonic, i.op_str) for i in decoded]
    check(actual == expected, (hex(start), actual))
    check(sum(i.size for i in decoded) == len(raw), "trailing bytes")


def inspect(owner, start, size, expected):
    check(owner <= start and start + size <= ends[owner], "outside FDE")
    body = elf[shift + owner:shift + ends[owner]]
    boundaries = {i.address for i in decoder.disasm(body, owner)}
    check(start in boundaries and (start + size in boundaries or start + size == ends[owner]),
          "instruction boundaries")
    raw = elf[shift + start:shift + start + size]
    verify_block(start, raw, expected)
    print(hex(start), raw.hex())
    for pos in range(size):
        changed = bytearray(raw)
        changed[pos] ^= 1
        try:
            verify_block(start, changed, expected)
        except ValueError:
            continue
        raise ValueError(("undetected mutation", hex(start + pos)))
    return size


def forwarding(site, scratch):
    """Status 17 stages bytes 3..111 before testing the second sentinel."""
    ops = [("movzx", "r13d, byte ptr [rsp + 0xf2]")]
    for n in range(0, 96, 16):
        ops.extend([
            ("movups", f"xmm0, xmmword ptr [rsp + {0xf3 + n:#x}]"),
            ("movaps", f"xmmword ptr [rsp + {scratch + n:#x}], xmm0"),
        ])
    ops.extend([
        ("movupd", "xmm0, xmmword ptr [rsp + 0x150]"),
        ("movupd", f"xmmword ptr [rsp + {scratch + 93:#x}], xmm0"),
        ("cmp", "ecx, 0x1a4"),
        ("je", hex(site + 44)),
    ])
    for n in (93, 80, 64):
        ops.extend([
            ("movups" if n == 93 else "movaps", f"xmm0, xmmword ptr [rsp + {scratch + n:#x}]"),
            ("movups", f"xmmword ptr [r15 + {n + 3:#x}], xmm0"),
        ])
    for i in range(4):
        ops.append(("movapd", f"xmm{i}, xmmword ptr [rsp + {scratch + i * 16:#x}]"))
    for i in reversed(range(4)):
        offset = hex(i * 16 + 3) if i else "3"
        ops.append(("movupd", f"xmmword ptr [r15 + {offset}], xmm{i}"))
    return ops + [
        ("mov", "word ptr [r15], ax"),
        ("mov", "byte ptr [r15 + 2], r13b"),
        ("jmp", hex(site + 54)),
    ]


def verify(parent, site, producer, drop, payload, other):
    check(all(x in ends for x in (producer, payload, other)), "callee FDE")
    check(ends[drop] == drop + 32, "outlined extent")
    print("caller", hex(parent), "drop", hex(drop))
    count = inspect(parent, site - 273, 29, [
        ("call", hex(producer)),
        ("mov", "r13d, eax"),
        ("movzx", "eax, word ptr [rsp + 0xf0]"),
        ("movzx", "ecx, ax"),
        ("cmp", "r13b, 0x11"),
        ("jne", hex(site)),
    ])
    scratch = 0x300 if parent == 0x2c31c70 else 0x1f0
    count += inspect(parent, site - 244, 244, forwarding(site, scratch))
    count += inspect(parent, site, 57, [
        ("cmp", "ecx, 0x1a3"),
        ("je", hex(site + 44)),
        ("cmp", "ecx, 0x1a2"),
        ("jne", hex(site + 31)),
        ("lea", "rdi, [rsp + 0xf8]"),
        ("call", hex(payload)),
        ("jmp", hex(site + 44)),
        ("lea", "rdi, [rsp + 0xf0]"),
        ("call", hex(other)),
        ("mov", "byte ptr [r15 + 2], r13b"),
        ("mov", "word ptr [r15], 0x1a3"),
        ("mov", "rax, r15"),
    ])
    count += inspect(parent, site + 151, 13, [
        ("lea", "rdi, [rsp + 0xf0]"),
        ("call", hex(drop)),
    ])
    count += inspect(drop, drop, 32, [
        ("movzx", "eax, word ptr [rdi]"),
        ("cmp", "eax, 0x1a3"),
        ("je", hex(drop + 26)),
        ("cmp", "eax, 0x1a2"),
        ("jne", hex(drop + 27)),
        ("add", "rdi, 8"),
        ("jmp", hex(payload)),
        ("ret", ""),
        ("jmp", hex(other)),
    ])
    return count


if __name__ == "__main__":
    total = sum(verify(*row) for row in CASES)
    print("rejected mutations", total)
