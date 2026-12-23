from chain import check, parents, decode, render, img

fixtures = []
for kind, name in enumerate((0x4519b0, 0x93c571)):
    for raw, n in [('03',3), ('fa00000000',250), ('fb0300',3), ('fbffff0000',65535),
                   ('fc03000000',3), ('fcffffffffaa',4294967295)]:
        fixtures.append((kind, bytes.fromhex(raw), n, name, 16+kind, 0x456bb0, 2))
check(fixtures, parents)
for kind, va, old, new in [(0,0x5aac76b,0x41,0x42), (1,0x5aac9d0,17,16)]:
    assert img.blob[img.offset(va)] == old
    original = decode(kind,b'\x03')[2]
    altered = decode(kind,b'\x03',{va:new})[2]
    assert render(original,0,0) != render(altered,0,0)
    print("rejected", hex(va), old, new, altered.hex())
