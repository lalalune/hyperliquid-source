"""Negative control: build the probe (LK_CODEGEN_UNITS picks the lk unit count) and compare body sizes only."""
import objects
import verify

image = objects.Image()
for (probe, start, _), (body, _rows) in zip(verify.TARGETS, verify.build(), strict=True):
    size = image.ends[start] - start
    print(probe, hex(start), "compiled", len(body), "target", size, "equal size" if len(body) == size else "size differs")
