"""#3927. Preserve the IPv4 address and handler context across both #115 listeners."""
import importlib.util
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-gossip-dispatch"
spec = importlib.util.spec_from_file_location("gossip_dispatch", HERE / "verify.py")
dispatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dispatch)


class Dispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = dispatch.u.load_target()

    def change(self, start, offset, mask=1):
        end = self.image.fdes[start]["end"]
        body = bytearray(self.image.body(start, end-start))
        body[offset] ^= mask
        return dispatch.Trace(self.image, {start: bytes(body)})

    def test_replay(self):
        for name, text in dispatch.report(self.image).items():
            self.assertEqual((HERE / name).read_text(), text)

    def test_address_family_and_handler_fields(self):
        for k, start in enumerate(dispatch.PARENTS):
            self.assertEqual(self.image.fdes[start]["end"] - start, 3038)
            for off in (0x4b4+3, 0x6da+4, 0x74c+3, 0x81c+4, 0x82c+3, 0x833+8, 0x9a5+1, 0x9ba+1):
                with self.subTest(start=hex(start), off=hex(off)), self.assertRaises(ValueError):
                    dispatch.listener(self.change(start, off), k)

    def test_writer_aliases(self):
        for k, (ctor, poll) in enumerate(zip(dispatch.CONSTRUCTORS, dispatch.PARENTS)):
            for fn, off in [(ctor, 0x6c+4), (ctor, 0x123-5*k+4), (poll, 0x553+3),
                            (poll, 0x671+4), (poll, 0x6fe+3), (poll, 0x78f+4)]:
                with self.subTest(fn=hex(fn), off=hex(off)), self.assertRaises(ValueError):
                    dispatch.listener(self.change(fn, off), k)

    def test_callback_table_swap_and_header_shift(self):
        for k, routes in enumerate(dispatch.ROUTES):
            for _, loader, _, callback in routes:
                for fn, off in [(loader, 0xce+3), (loader, 0x10c+4), (callback, 0x1db+3)]:
                    with self.subTest(fn=hex(fn), off=hex(off)), self.assertRaises(ValueError):
                        dispatch.listener(self.change(fn, off), k)

    def test_timer_copies_and_flag_origin(self):
        for k, start in enumerate(dispatch.CHILDREN):
            copies = dispatch.handler(dispatch.Trace(self.image), k)
            self.assertEqual(copies[2][1], copies[3][1])
            self.assertNotEqual(copies[2][2], copies[3][2])
            # Shift the fourth copy's source one byte while retaining all six lengths.
            with self.assertRaisesRegex(ValueError, "handler reloads"):
                dispatch.handler(self.change(start, (0x364, 0x361)[k]+4), k)
            # Change the greeting byte source from send_abci to broadcast_group.
            with self.assertRaisesRegex(ValueError, "movzx"):
                dispatch.handler(self.change(start, (0x613, 0x753)[k]+5, 3), k)

    def test_registry_length_and_rejection_discriminants(self):
        handler = dispatch.CHILDREN[1]
        for start, offset in [(0x4fac6a0, 0x3a+3), (0x4fabf60, 0x7b+3),
                              (0x4fac710, 0x42+3), (handler, 0xd20+1),
                              (handler, 0xe73+4), (handler, 0xf8f+4), (handler, 0x1339+2)]:
            with self.subTest(start=hex(start), off=hex(offset)), self.assertRaises(ValueError):
                dispatch.rejections(self.change(start, offset))
