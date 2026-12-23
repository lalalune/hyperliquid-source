"""ELF VAs for the Ust writers, ordered by their three sequence callers."""
# Partition entries give (parent, key, string site, sequence site, field offset),
# sequence FDE, borrowed and buffered element sites, then row FDEs.
PARTITIONS = (
    ([(0x2a8b860, 0x604fc4, 0x2a8b9e4, 0x2a8ba0f, 0x968)],
     0x2253210, 0x22534a0, 0x2253629, 0x2414b20, 0x2414400),
    ([(0x3c13960, 0x7b9f36, 0x3c14770, 0x3c1479d, 0x968)],
     0x4180ab0, 0x4180d40, 0x4180ec9, 0x421f360, 0x421f880),
    ([(0x5480950, 0x929376, 0x5480b93, 0x5480bbe, 0x968),
      (0x5481900, 0x929376, 0x5481b43, 0x5481b6e, 0x14d8)],
     0x52b2230, 0x52b24b6, 0x52b262f, 0x54a8880, 0x54a8da0),
)

# Each tuple orders the independently decoded endpoints, including data.
# The boolean marker at f goes through the isolated rmp Marker::to_u8.
BUFFER = (
    (0x25e7540, 0x25e7c10, 0x25e9f10, 0x25e8e80, 0x226cf70,
     0x25eab50, 0x5ed2f5, 0x25e8bf0, 0x24596c0, 0x2459a90, 0x231e050),
    (0x3d4f9a0, 0x3d50540, 0x3d51450, 0x3d50f20, 0x419a5c0,
     0x3d52310, 0x7c8432, 0x41c6610, 0x4309120, 0x4309540, 0x43bd910),
    (0x57cdfd0, 0x57cee80, 0x57cfd20, 0x4e38270, 0x52f9680,
     0x57d0b20, 0x928f85, 0x57cf5d0, 0x5673b90, 0x5677940, 0x5963a10),
)

BORROW = (
    (0x25e7670, 0x25e7940, 0x25e9c70, 0x25e92f0, 0x226f130,
     0x25e8750, 0x2458130, 0x2458220, 0x231dc90,
     (0x5ed3b9, 0x5ed3bb, 0x5ed3bc, 0x5ed3bd, 0x5ed339, 0x5ed3be, 0x5ed3c0)),
    (0x3d4f6d0, 0x3d50270, 0x3d517e0, 0x3d50670, 0x41a0380,
     0x41c6110, 0x43093d0, 0x43091d0, 0x43bd550,
     (0x7c8429, 0x7c842b, 0x7c842c, 0x7c842d, 0x7c842e, 0x7c842f, 0x7c8431)),
    (0x57ce100, 0x57ceba0, 0x57d00b0, 0x4e386d0, 0x52fd6d0,
     0x57cf860, 0x5675cd0, 0x5676fe0, 0x5963650,
     (0x92954d, 0x92954f, 0x929550, 0x929551, 0x929552, 0x929553, 0x929555)),
)

# Abstraction field (table in field or tail call), optional s field.
ENUM = (
    (0x2458130, 0x24596c0, 0x24150c0, 0x5ed338, 0x5ed291),
    (0x3c29fe0, 0x3c29cc0, 0x4220020, 0x7c8434, 0x7c82b9),
    (0x4d93a20, 0x4d93c70, 0x54a9b20, 0x929557, 0x929583),
)


def expected(part, buffered):
    """Return role and destination in ascending operand-field order."""
    ml, al, u, i, t, m, r, string, a, s, reserve = BUFFER[part]
    if not buffered:
        ml, al, u, i, t, string, a, s, grow, keys = BORROW[part]
        names = dict(zip(('ln', 'R', 'C', 'P', 't', 'no', 'f'), keys, strict=True))

    def key(text):
        if buffered and text != 'r':
            return []
        return [(text.encode(), r if text == 'r' else names[text]), ('write_str', string)]

    edges = [('write_map_len', ml), ('write_array_len', al)]
    for name in ('ln', 'R', 'C', 'P'):
        edges += key(name) + [('write_uint', u) if name in ('ln', 'R') else ('write_sint', i)]
    edges += key('t') + [(b'Time', 0x459f78), ('serialize_newtype_struct', t)]
    edges += key('no') + [('write_uint', u)]
    edges += key('f') + [('convert', m)]
    edges += key('r') + [('write_uint', u)]
    if part == 0:
        edges += [(b'a', 0x5ed2cd), ('named', a)]
    else:
        edges += [('abstraction', a)]
    edges += [('switch', s)]
    if buffered:
        edges += [('do_reserve_and_handle', reserve)] * 15
    else:
        edges += [('finish_grow', grow), ('convert', m), ('do_reserve_and_handle', reserve)]
    return edges
