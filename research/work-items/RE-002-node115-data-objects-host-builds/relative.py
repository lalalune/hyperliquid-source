"""Follow relative string tables (`switch.table.*.rel`): 32-bit cells that hold text address minus table address.

compare.py stops at such a table, because its cells lead out of the function's section. Here every cell of the node's table must name
an address where the complete text that the compiled cell names is equal. The texts are then kept like any other equal object. The
table itself is not kept: the bytes of a cell depend on where the original link put the texts.
"""


def patch(rerun):
    compare, objects = rerun.compare, rerun.objects

    class Capture(rerun.Capture):
        def data(self, obj, sec, offset, va, ctx):
            verdict = super().data(obj, sec, offset, va, ctx)
            name, typ, flags, _, size, _, _ = obj.secs[sec]
            if verdict not in (compare.OPEN, compare.DIFFERENT) or typ == 8 or flags & objects.MERGE or not size or size % 4:
                return verdict
            rows, base = list(obj.rela(sec)), va - offset
            if [r[0] for r in sorted(rows)] != list(range(0, size, 4)) or any(r[1] != 2 for r in rows):
                return verdict
            try:
                image = self.t.node.read(base, size)
            except ValueError:
                return verdict
            for off, _, sym, add in rows:
                home, s = self.resolve(obj, sym)
                if home is None or home.secs[s[3]][2] & objects.EXEC:
                    return verdict
                cell = int.from_bytes(image[off:off + 4], 'little', signed=True)
                # the addend of a cell is its offset in the table plus the offset of the text in its section
                if self.symbol(obj, sym, add - off, base + off + cell - add, None) != compare.EQUAL:
                    return verdict
            self.ranges[(base, size)] = (compare.EQUAL, name.split('.')[1], len(rows), 0, 0, 0, 0, b'')
            return compare.EQUAL

    rerun.Capture = Capture
