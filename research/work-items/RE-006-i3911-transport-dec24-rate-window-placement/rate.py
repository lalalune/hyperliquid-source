"""Blind placement of four more transport windows, with the rules of the packet of the nine own windows.

Changes to those rules:
  copies    constants that occur more than 200 times are all looked up; the older search stops at 200, which loses the
            16 bytes 0xff that every empty hash table points to
  pool      a pointer to the start of a merged constant pool means its first constant, not the whole pool
  role, declared   the callees and cells of these four functions, by the registry label or the packet that names them
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(  # a private copy: the lists below replace those of the module
    'transport_i3911_rate_rules', HERE.parent / 'RE-006-i3911-transport-dec24-own-window-placement/place.py')
rules = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rules)

CELLS = {'_ZN12node115_base10build_mode9ARGUMENTS': 0x64f01c0,  # RE-001-node115-foundation-build-mode
         '_ZN4base8boundary6report': 0x150b310,  # RE-001-i3906-dec24-crit-msg-payload
         '_ZN6report8SETTINGS': 0x64f06c0,  # RE-001-i11363-w45-static-config-object
         '_ZN8location7ENABLED': 0x64ffe50}  # RE-001-node115-liner-inputs
ROLES = {'_ZN6report10open_liner': 'dailyliner constructor with registered directory',
         '_ZN6report11into_hourly': 'dailyliner switch to hourly paths',
         'open_tracker': 'filemodtimetracker<multiplier>::load_or_default',
         'daily_liner..DailyLiner$GT$': 'drop of the rolling record writer, with its last flush',
         '_ZN4base1u13write_to_file': 'ip alert configuration savep writer',
         '_ZN8location3now': '_zn6chrono6offset3utc3utc3now',
         '_ZN8location4tick': 'ip registry utc cadence',
         '_ZN8location6rotate': 'foundation daily and hourly rotation',
         '_ZN8location4open': 'base/src/liner.rs:28:38 liner::new',
         '_ZN11report_rows5write': 'profiled lock writer delay json frame'}
rules.CELLS, rules.ROLES = CELLS, ROLES
LIMIT = 200


class Placer(rules.Placer):
    CELLS = CELLS

    def data(self, obj, sec, value, size):
        pool = re.search(r'^\.rodata\.cst(\d+)$', obj.section_name(sec))
        if pool and not size:
            size = int(pool[1])
        found = super().data(obj, sec, value, size)
        if len(found) < LIMIT or any(value <= at < value + (size or 1 << 62) for at in obj.relocations(sec)):
            return found
        raw, image = obj.section(sec)[value:value + size if size else None], self.node.target.secs['.rodata']
        if len(raw) < 16:  # shorter constants occur everywhere
            return found
        blob, align = self.node.data[image['offset']:image['offset'] + image['size']], max(1, obj.sh[sec][8])
        found, at = [], blob.find(raw)
        while at >= 0:
            if (image['address'] + at) % align == 0:
                found.append(image['address'] + at)
            at = blob.find(raw, at + 1)
        return found


rules.Placer = Placer
