#!/usr/bin/env python3
"""Compare the gossip config loader with node #115.

The extraction, comparison and registration are those of the fallback packet, and the operand
checks those of the checkpoint worker packet. This file supplies the function and its operands.
"""
import importlib.util
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'gossip_config_fallback_match', ROOT / 'research/work-items/RE-012-node115-gossip-config-fallback-match/rebuild.py')
FALLBACK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FALLBACK)
LINK = FALLBACK.LINK

FALLBACK.PACKET, FALLBACK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
FALLBACK.PICK = {'loader': 'ReloadableGossipConfig4load17h'}
LINK.FUNCTIONS = {'loader': (0x5644fd0, 'Gossip config loader, node/src/gossip_config.rs:60', 'node-runtime', None)}
LINK.OWN = {}
# Stand-ins and callees whose own packets name them. They are bound by address only.
LINK.NAMED = {
    'base7is_file': 0x1500d20, 'FileModTimeTracker$LT$T$GT$4load': 0x57d25e0, 'base6report': 0x150b310,
    '13gossip_config7PROGRAM': 0x64f0190, 'LimitedDisplay$LT$T$GT$': 0x582a220,
    'alloc..string..String$u20$as$u20$core..fmt..Display': 0x543c610, 'GossipConfigInner$u20$as$u20$core..fmt..Debug': 0x5656a20,
    '5alloc18handle_alloc_error': 0x141e251, 'Display$u20$for$u20$anyhow..Error$GT$3fmt': 0x1457050,
    'error..ErrorImpl$GT$7display': 0x1456ae0, '9panicking13assert_failed': 0x5a5d3b7,
    '.rodata._ZN4node13gossip_config22ReloadableGossipConfig4load': 0x9287b4}
LINK.IMPORTS = {
    '_rjem_malloc': '_rjem_malloc', '_rjem_sdallocx': '_rjem_sdallocx', '7raw_vec12handle_error': '7raw_vec12handle_error',
    'panic_in_cleanup': 'panic_in_cleanup', '3utc3Utc3now': '3utc3Utc3now', '5futexNtB5_4Once4call': '4Once4call',
    '5stdio6__print': '5stdio6__print', 'DelayedFormat': 'DelayedFormat', 'unwrap_failed': 'unwrap_failed',
    '16lock_shared_slow': '16lock_shared_slow', '18unlock_shared_slow': '18unlock_shared_slow',
    'drop_in_place$LT$node..gossip_config..ReloadableGossipConfig$GT$': 'Drop of the tracked or fixed gossip config',
    '9panicking5panic': '9panicking5panic'}

PLAIN, DESCRIBE = LINK.name_of, LINK.describe


def describe(picked, data, own=()):
    """Number the instances of one generic: the function uses `<&T as Display>::fmt` for two types."""
    seen = {}

    def name_of(symbol):
        text = PLAIN(symbol)
        instances = seen.setdefault(text, [])
        if symbol not in instances:
            instances.append(symbol)
        count = instances.index(symbol)
        return f'{text}#{count + 1}' if count else text

    LINK.name_of = name_of
    try:
        return DESCRIBE(picked, data, own)
    finally:
        LINK.name_of = PLAIN


EXTRACT, BUILD = FALLBACK.extract, FALLBACK.build


def jump_table(directory):
    """Offsets in the function that the compiled jump table of `match chain` leads to."""
    for path in sorted(Path(directory).glob('target/release/deps/hl-*.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for section in elf.iter_sections():
                if section.name.startswith('.rela.rodata.') and FALLBACK.PICK['loader'] in section.name:
                    symbols = elf.get_section(section['sh_link'])
                    rows = sorted(((r['r_offset'], r['r_info_sym'], r['r_addend']) for r in section.iter_relocations()))
                    LINK.require([r[0] for r in rows] == list(range(0, 4 * len(rows), 4)), 'Unexpected jump table')
                    LINK.require(all(symbols.get_symbol(r[1])['st_value'] == 0 for r in rows), 'Unexpected symbol')
                    return [addend - at for at, _, addend in rows]
    raise ValueError('No jump table')


def extract(directory):
    result = EXTRACT(directory)
    result['loader']['jump_table'] = jump_table(directory)
    return result


def build(compiled):
    """As the fallback packet does, and compare the jump table entry by entry."""
    body, document = BUILD(compiled)
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    start = LINK.FUNCTIONS['loader'][0]
    table, = {int(r['destination'], 16) for r in document['operands'] if r['symbol'].startswith('.rodata.')}
    expected = compiled['loader']['jump_table']
    native = [table + v - start for v in struct.unpack(f'<{len(expected)}i', elf.read(table, 4 * len(expected)))]
    LINK.require(native == expected, 'Jump table differs')
    document['jump_table'] = {'address': hex(table), 'blocks': [hex(start + v) for v in native]}
    return body, document


LINK.describe = describe
FALLBACK.extract, FALLBACK.build = extract, build
LINK.NAMED |= {'$LT$$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt#2': 0x4e395b0}

if __name__ == '__main__':
    FALLBACK.main()
