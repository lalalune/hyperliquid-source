"""Additional evidence from repeated compiler specializations and duplicate-field diagnostics."""
import collections
import re

from paths import SPOT, PERP, relative, verify

DUP = b'\x11duplicate field `\xc0\x01`\0'

def extend(links):
    class BookLinker(links.Linker):
        def prepare(self):
            verify(self.image)
            super().prepare()
            self.labels = collections.defaultdict(collections.Counter)
            # Each diagnostic materializes the one-byte name and the duplicate-field
            # format separately. Find outside xrefs to that exact format record.
            fmt, = self.literal_hits(DUP)
            im = self.image
            for m in re.finditer(rb'\x48\x8d\x35', im.text):
                pos = im.text_va + m.start()
                if relative(im, pos+3) != fmt or im.fde(pos) in self.scope:
                    continue
                for hit in re.finditer(rb'\x48\x8d\x05', im.body(pos-80, pos)):
                    site = pos - 80 + hit.start()
                    at = relative(im, site + 3)
                    if im.fde(site) != im.fde(pos) or not im.rodata_va <= at < im.rodata_va+len(im.rodata):
                        continue
                    if not re.search(rb'\x48\xc7[\x44\x84]\x24.{1,4}\x01\0\0\0', im.body(site+7, site+30), re.S):
                        continue
                    key = im.rodata[at-im.rodata_va:at-im.rodata_va+1]
                    self.labels[key][at] += 1
            for key in b'brUu':
                print('outside field uses', chr(key), sorted((hex(a), n) for a,n in self.labels[bytes([key])].items()))

        def predict(self, field, start):
            data = bytes.fromhex(field.get('bytes',''))
            if data.startswith(DUP):
                fmt, = self.literal_hits(DUP)
                return fmt, 'terminated-format'
            if len(data) == 1:
                choices = sorted(a for a, count in self.labels[data].items() if count >= 10)
                if len(choices) == 3:
                    return choices[sorted(self.scope).index(start)//2], 'outside-name-pools'
            if field['offset'] == 0x1c7:
                assert 'UserStateSerde' in field['code'] and 'Field' in field['code']
                choices = sorted(self.candidates(field, start), key=lambda a: abs(a-start))
                assert len(choices) == 3 and abs(choices[0]-start)*4 < abs(choices[1]-start)
                return choices[0], 'nearest-field-reader'
            if field['offset'] == 0xc2:
                assert field['kind'] == 9 and 'any_num' in field['code']
                # Leave the tested reader out. Its two same-market peers must
                # agree on a GOT slot backed by the compiled numeric decoder.
                own, other = (SPOT, PERP) if start in SPOT else (PERP, SPOT)
                want, = {relative(self.image, a+0xc2) for a in own if a != start}
                wrong, = {relative(self.image, a+0xc2) for a in other}
                assert want != wrong and {want, wrong} <= set(self.candidates(field, start))
                print('any_num', hex(start), hex(want), hex(self.image.relative[want]), 'reject', hex(wrong))
                return want, 'same-market-peers'
            return super().predict(field, start)
    return BookLinker
