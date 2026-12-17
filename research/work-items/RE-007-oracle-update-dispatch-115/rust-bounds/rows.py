import re007_oracle_dispatch_115 as d

image = d.load_image()
rig = d.Rig(image)
m = d.M64
for cls, book, count, limit in [
    (10, 0, 0, 0), (m, 0, 0, 1), (9, 0, 0, 0), (9, 2, 3, 6),
    (9, 2, 3, 5), (0, 2, 3, 4), (0, m-2, 1, m), (0, m-2, 2, m),
    (0, m-2, 3, m), (0, 1, m, 2), (0, 0, 1 << 63, m), (0, 0, 1 << 63, 1),
]:
    fx = d.body_fixture(d.case_rng("body", 0))
    fx.q(d.STATE + 0x10, book)
    fx.q(d.CTX + 0x78, limit)
    cfg = dict(classify=cls, count=count, validate_out=d.p16(0x156) + bytes(110))
    status, _, trace, mem = rig.run(d.BODY_FN, fx, {d.RDI:d.OUT, d.RSI:d.STATE, d.RDX:d.CTX}, cfg)
    assert status == "ret"
    print(cls, book, count, limit, mem[d.OUT-d.H:d.OUT-d.H+2].hex(), *(t[0] for t in trace))
