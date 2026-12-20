"""Destroy prevalidation guards for the CTR/ROT13 provider model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ctr_rot13_provider_115 as subject


class DestroyPrevalidateTests(unittest.TestCase):
    def test_double_destroy_refused(self):
        provider = subject.create_provider_1_test([None])
        subject.destroy_provider(provider)
        counts = (provider.wrapper.use_count, provider.wrapper.weak_count)
        with self.assertRaisesRegex(ValueError, "already destroyed"):
            subject.destroy_provider(provider)
        self.assertEqual(
            (provider.wrapper.use_count, provider.wrapper.weak_count),
            counts)

    def test_nameless_group_refused_before_cipher_release(self):
        provider = subject.create_provider_1_test([None])
        provider.groups = [{}]
        use = provider.wrapper.use_count
        with self.assertRaisesRegex(ValueError, "groups"):
            subject.destroy_provider(provider)
        self.assertEqual(provider.wrapper.use_count, use)
        self.assertFalse(provider.destroyed)

    def test_duck_provider_refused_and_exact_still_destroys(self):
        class Duck:
            deleting_dtor = subject.DTOR_CTR
            destroyed = False
            cipher = None
            groups = []

        with self.assertRaisesRegex(ValueError, "exact"):
            subject.destroy_provider(Duck())
        provider = subject.init_provider(subject.SharedPtr(None, None))
        trace = subject.destroy_provider(provider)
        self.assertIn(("free_object", subject.PROVIDER_SIZE), trace)
        self.assertTrue(provider.destroyed)


if __name__ == "__main__":
    unittest.main()
