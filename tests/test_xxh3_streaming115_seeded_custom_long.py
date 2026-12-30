import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
import xxh3_streaming115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_seeded_long_path(self):
        data = bytes((i * 7 + 3) & 0xff for i in range(241))
        st = mod.XXH3State(); st.reset(); st.use_seed = 1; st.seed = 1
        st.update(data[:100]); st.update(data[100:])
        self.assertEqual(st.digest(), 0x35969643e9fd05d4)
        self.assertEqual(st.digest(),
                         mod.ref_oneshot(data, mod.KSECRET, 1))
        data = bytes((i * 13 + 1) & 0xff for i in range(1000))
        st = mod.XXH3State(); st.reset(); st.use_seed = 1; st.seed = 7
        for i in range(0, 1000, 256):
            st.update(data[i:i + 256])
        self.assertEqual(st.digest(), 0x3ee2a3272cbd093c)
    def test_custom_secret_geometry(self):
        secret = bytes((i * 11 + 5) & 0xff for i in range(136))
        st = mod.XXH3State(); st.reset()
        st.custom_secret = secret
        st.nb_stripes_per_block = 9; st.secret_limit = 72
        st.update(bytes(300))
        self.assertEqual(st.digest(), 0xa8b147d708842149)
        data = bytes((i * 13 + 1) & 0xff for i in range(1000))
        st = mod.XXH3State(); st.reset()
        st.custom_secret = secret
        st.nb_stripes_per_block = 9; st.secret_limit = 72
        for i in range(0, 1000, 63):
            st.update(data[i:i + 63])
        self.assertEqual(st.digest(), 0xe890aa7f166cf385)
    def test_default_unchanged(self):
        st = mod.XXH3State(); st.reset(); st.update(b"a")
        self.assertEqual(st.digest(), 0xe6c632b61e964e1f)
if __name__ == "__main__":
    unittest.main()
