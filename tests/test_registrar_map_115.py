"""Tests for tools/registrar_map_115.py (RE-001-registrar-map-115).

Every expectation is target-grounded: field offsets, sizes, literals and
census counts come from the packet's verbatim excerpts and census; the
seeded chains exercise the ctor replay and the destructor end to end.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import registrar_map_115 as m


class StaticInitTests(unittest.TestCase):
    def test_empty_state_invariants(self):
        mem = m.Memory()
        reg, strings, atexit = m.static_init(mem)
        self.assertTrue(reg.is_empty_state())
        self.assertEqual(reg.buckets, reg.single_bucket)
        self.assertEqual(reg.buckets, m.MAP_ADDR + m.MAP_SINGLE_BUCKET)
        self.assertEqual(reg.bucket_count, 1)
        self.assertIsNone(reg.before_begin)
        self.assertEqual(reg.element_count, 0)
        self.assertEqual(reg.max_load_factor, 1.0)
        self.assertEqual(reg.next_resize, 0)
        self.assertIsNone(reg._get(m.MAP_SINGLE_BUCKET))

    def test_build_info_strings_are_heap_and_exact(self):
        mem = m.Memory()
        _, strings, _ = m.static_init(mem)
        self.assertEqual(strings[0x65095C0].value(), m.BUILD_SHA)
        self.assertEqual(strings[0x65095A0].value(), m.BUILD_TAG)
        self.assertEqual(strings[0x6509580].value(), m.BUILD_DATE)
        for s in strings.values():
            # All three literals exceed the 15-byte SSO limit: heap storage.
            self.assertFalse(s.is_local())
            self.assertEqual(s.length, len(s.value()))
            self.assertEqual(s.capacity, len(s.value()))
        self.assertEqual(len(m.BUILD_SHA), 40)
        self.assertEqual(len(m.BUILD_TAG), 28)
        self.assertEqual(len(m.BUILD_DATE), 38)

    def test_max_load_factor_bits(self):
        import struct
        self.assertEqual(
            struct.pack("<f", m.MAX_LOAD_FACTOR).hex(), "0000803f")
        self.assertEqual(m.MAX_LOAD_FACTOR_BITS, 0x3F800000)

    def test_atexit_registration_order(self):
        mem = m.Memory()
        _, _, atexit = m.static_init(mem)
        self.assertEqual(atexit, [
            ("std::string::~basic_string", 0x65095C0),
            ("std::string::~basic_string", 0x65095A0),
            ("std::string::~basic_string", 0x6509580),
            ("registrar_map_destructor", m.MAP_ADDR),
        ])

    def test_map_object_size_and_neighbours(self):
        self.assertEqual(m.MAP_SIZE, 0x38)
        self.assertEqual(m.MAP_ADDR + m.MAP_SIZE, 0x6509578)
        # The next global (date string) starts 8 bytes later.
        self.assertEqual(0x6509580 - (m.MAP_ADDR + m.MAP_SIZE), 8)


class StringAssignTests(unittest.TestCase):
    def setUp(self):
        self.mem = m.Memory()
        self.obj = self.mem.alloc(0x20)

    def test_sso_boundaries(self):
        for text in ("", "x", "123456789012345"):
            s = m.string_assign(self.mem, self.obj, text)
            self.assertTrue(s.is_local(), text)
            self.assertEqual(s.value(), text)
            self.assertEqual(s.length, len(text))
            self.assertEqual(s.ptr, s.sso_buffer)

    def test_heap_boundary(self):
        s = m.string_assign(self.mem, self.obj, "1234567890123456")
        self.assertFalse(s.is_local())
        self.assertEqual(s.value(), "1234567890123456")
        self.assertEqual(s.length, 16)
        self.assertEqual(s.capacity, 16)
        # Heap allocation is length + 1 (room for the NUL).
        allocs = [op for op in self.mem.ops if op[0] == "alloc"]
        self.assertEqual(allocs[-1], ("alloc", s.ptr, 17))

    def test_null_input_raises_logic_error(self):
        with self.assertRaises(m.LogicError) as ctx:
            m.string_assign(self.mem, self.obj, None)
        self.assertEqual(str(ctx.exception), m.NULL_CTOR_MESSAGE)

    def test_null_input_writes_only_the_data_pointer(self):
        # 0x5f20502 stores the pointer, then the null test at 0x5f20505
        # throws: the length and capacity stores are never reached.
        s = m.StdString(self.mem, self.obj)
        with self.assertRaises(m.LogicError):
            m.string_assign(self.mem, self.obj, None)
        self.assertEqual(s.ptr, s.sso_buffer)
        self.assertIsNone(s.length)
        self.assertIsNone(s.capacity)

    def test_length_stops_at_the_first_nul(self):
        # strlen at 0x5f20517 sizes the copy.
        s = m.string_assign(self.mem, self.obj, "ab\0" + "c" * 20)
        self.assertTrue(s.is_local())
        self.assertEqual((s.value(), s.length), ("ab", 2))

    def test_first_write_is_sso_pointer(self):
        # The helper writes the SSO-buffer address into the data pointer
        # before branching on the input (observed at 0x5f20502).
        s = m.string_assign(self.mem, self.obj, "ab")
        self.assertEqual(s.ptr, s.sso_buffer)
        self.assertEqual(s.value(), "ab")


class CtorReplayTests(unittest.TestCase):
    def _seeded_map(self, pairs):
        mem = m.Memory()
        reg, _, _ = m.static_init(mem)
        # Build a 3-node chain: head -> ... ; before_begin points at head.
        prev = None
        head = None
        addrs = []
        for name, manager in pairs:
            addr = mem.alloc(m.NODE_SIZE)
            node = m.RegistrarNode(mem, addr, name, manager)
            addrs.append(addr)
            if prev is not None:
                prev.nxt = addr
            else:
                head = addr
            prev = node
        reg._set(m.MAP_BEFORE_BEGIN, head)
        reg._set(m.MAP_ELEMENT_COUNT, len(pairs))
        return mem, reg, addrs

    def test_empty_map_replay_is_vacuous(self):
        mem = m.Memory()
        reg, _, _ = m.static_init(mem)
        seen = []
        visited = m.ctor_replay(reg, lambda name, creator: seen.append((name, creator)))
        self.assertEqual(visited, [])
        self.assertEqual(seen, [])

    def test_seeded_chain_replays_in_order(self):
        pairs = [("TTL", "ttl-creator"), ("encryption", "enc-creator"),
                 ("Statistics", None)]
        mem, reg, _ = self._seeded_map(pairs)
        seen = []
        visited = m.ctor_replay(reg, lambda n, c: seen.append((n, c)))
        self.assertEqual([n for n, _ in visited], ["TTL", "encryption", "Statistics"])
        self.assertEqual(seen, visited)
        # The creator recorded is the manager pointer (opaque identity).
        self.assertEqual(visited[0][1], "ttl-creator")
        self.assertEqual(visited[1][1], "enc-creator")
        self.assertIsNone(visited[2][1])

    def test_node_layout_offsets(self):
        mem = m.Memory()
        addr = mem.alloc(m.NODE_SIZE)
        node = m.RegistrarNode(mem, addr, "TTL", "mgr")
        # Name string lives at node+0x08; creator function at node+0x28;
        # its manager at node+0x38; hash slot at node+0x48.
        self.assertEqual(node.key.value(), "TTL")
        self.assertEqual(mem.get(addr + m.NODE_VALUE, m.FN_MANAGER), "mgr")
        self.assertEqual(mem.get(addr, m.NODE_HASH), None)
        self.assertEqual(m.NODE_SIZE, 0x50)


class MapDestroyTests(unittest.TestCase):
    def _seeded_map(self, pairs, heap_names=True):
        mem = m.Memory()
        reg, _, _ = m.static_init(mem)
        prev = None
        head = None
        for name, manager in pairs:
            addr = mem.alloc(m.NODE_SIZE)
            node = m.RegistrarNode(mem, addr, name, manager)
            if prev is not None:
                prev.nxt = addr
            else:
                head = addr
            prev = node
        reg._set(m.MAP_BEFORE_BEGIN, head)
        reg._set(m.MAP_ELEMENT_COUNT, len(pairs))
        return mem, reg

    def test_destroy_calls_manager_op3_in_chain_order(self):
        calls = []

        def manager(functor, same, op):
            calls.append((functor, same, op))

        mem, reg = self._seeded_map(
            [("TTL", manager), ("encryption", manager), ("short", None)])
        destroyed = m.map_destroy(mem, reg)
        self.assertEqual([n for n, _ in destroyed],
                         ["TTL", "encryption", "short"])
        self.assertEqual([c for _, c in destroyed], [True, True, False])
        # Manager op 3 (destroy), called with (functor, functor).
        self.assertEqual(len(calls), 2)
        for functor, same, op in calls:
            self.assertEqual(functor, same)
            self.assertEqual(op, 3)

    def test_destroy_frees_nodes_sized_0x50(self):
        mem, reg = self._seeded_map([("TTL", None), ("encryption", None)])
        frees_before = [op for op in mem.ops if op[0] == "free"]
        m.map_destroy(mem, reg)
        node_frees = [op for op in mem.ops if op[0] == "free"
                      and op not in frees_before]
        # Two node frees (0x50 each); the heap name buffers are freed too
        # only for names longer than the SSO limit -- "TTL" (3) and
        # "encryption" (10) are both SSO, so no string-buffer frees.
        self.assertEqual(len(node_frees), 2)
        self.assertTrue(all(op[2] == 0x50 for op in node_frees),
                        node_frees)

    def test_destroy_frees_heap_key_buffers(self):
        mem, reg = self._seeded_map(
            [("a-very-long-library-name", None)])
        # The long name allocated a heap buffer of len+1.
        heap_bufs = [op for op in mem.ops
                     if op[0] == "alloc" and op[2] == len("a-very-long-library-name") + 1]
        self.assertEqual(len(heap_bufs), 1)
        buf = heap_bufs[0][1]
        m.map_destroy(mem, reg)
        self.assertIn(("free", buf, len("a-very-long-library-name") + 1),
                      mem.ops)

    def test_destroy_tears_down_buckets(self):
        mem, reg = self._seeded_map([("TTL", None)])
        destroyed = m.map_destroy(mem, reg)
        self.assertEqual(len(destroyed), 1)
        # Empty map: buckets == single bucket, so no array free; the
        # memset still runs over count*8 == 8 bytes.
        self.assertIn(("memset", reg.single_bucket, 8), mem.ops)
        self.assertEqual(reg.element_count, 0)
        self.assertIsNone(reg.before_begin)
        self.assertNotIn(("free", reg.single_bucket, 8), mem.ops)

    def test_destroy_frees_heap_bucket_array(self):
        mem, reg = self._seeded_map([("TTL", None)])
        # Simulate a grown map: 8 buckets on the heap.
        buckets = mem.alloc(8 * 8)
        reg._set(m.MAP_BUCKETS, buckets)
        reg._set(m.MAP_BUCKET_COUNT, 8)
        m.map_destroy(mem, reg)
        self.assertIn(("memset", buckets, 64), mem.ops)
        self.assertIn(("free", buckets, 64), mem.ops)


    def test_manager_writes_are_seen_by_the_rest_of_the_walk(self):
        # Bucket count and pointer are loaded at 0x620a569/0x620a56e,
        # after every manager call at 0x620a53b.
        def grow(functor, same, op):
            buckets = mem.alloc(4 * 8)
            reg._set(m.MAP_BUCKETS, buckets)
            reg._set(m.MAP_BUCKET_COUNT, 4)
            grown.append(buckets)

        grown = []
        mem, reg = self._seeded_map([("TTL", grow)])
        m.map_destroy(mem, reg)
        self.assertEqual(mem.ops[-2:], [("memset", grown[0], 32),
                                        ("free", grown[0], 32)])
        self.assertNotIn(("memset", reg.single_bucket, 8), mem.ops)

        # The second node's manager is loaded at 0x620a523 on its own
        # iteration, after the first manager ran.
        def clear_second(functor, same, op):
            mem.put(second + m.NODE_VALUE, m.FN_MANAGER, None)

        def never(functor, same, op):
            raise AssertionError("cleared manager was called")

        mem, reg = self._seeded_map([("one", clear_second), ("two", never)])
        second = reg.chain()[1]
        self.assertEqual(m.map_destroy(mem, reg),
                         [("one", True), ("two", False)])

        # The current node's successor is loaded before its manager
        # (0x620a527), so cutting the link there changes nothing.
        def cut_own_link(functor, same, op):
            mem.put(functor - m.NODE_VALUE, m.NODE_NXT, None)

        mem, reg = self._seeded_map([("one", cut_own_link), ("two", None)])
        self.assertEqual([n for n, _ in m.map_destroy(mem, reg)],
                         ["one", "two"])

        # The key pointer is loaded after the manager (0x620a53d).
        def rekey(functor, same, op):
            key = functor - m.NODE_VALUE + m.NODE_KEY
            m.string_dispose(mem, key)
            m.string_assign(mem, key, "another-long-library-name")

        mem, reg = self._seeded_map([("a-very-long-library-name", rekey)])
        m.map_destroy(mem, reg)
        self.assertEqual(
            [op[2] for op in mem.ops if op[0] == "free"],
            [len("a-very-long-library-name") + 1,
             len("another-long-library-name") + 1, m.NODE_SIZE])

    def test_memset_nulls_the_single_bucket(self):
        # A populated single-bucket map points its slot at
        # before_begin; the memset at 0x620a580 clears it.
        mem, reg = self._seeded_map([("TTL", None)])
        reg._set(m.MAP_SINGLE_BUCKET, reg.addr + m.MAP_BEFORE_BEGIN)
        m.map_destroy(mem, reg)
        self.assertIsNone(reg._get(m.MAP_SINGLE_BUCKET))
        self.assertTrue(reg.is_empty_state())


class NullQwordTests(unittest.TestCase):
    def test_zero_links_and_managers_are_null(self):
        # test/je at 0x61f923f, 0x61f925b, 0x620a50f, 0x620a52a and
        # 0x620a564: address 0 ends the chain and is no manager.
        for null in (0, 1 << 64):
            mem = m.Memory()
            reg, _, _ = m.static_init(mem)
            reg._set(m.MAP_BEFORE_BEGIN, null)
            self.assertTrue(reg.is_empty_state())
            self.assertEqual(reg.chain(), [])
            self.assertEqual(m.ctor_replay(reg, lambda n, c: None), [])
            self.assertEqual(m.map_destroy(mem, reg), [])
            addr = mem.alloc(m.NODE_SIZE)
            node = m.RegistrarNode(mem, addr, "TTL", null)
            node.nxt = null
            reg._set(m.MAP_BEFORE_BEGIN, addr)
            self.assertEqual(reg.chain(), [addr])
            self.assertEqual(m.ctor_replay(reg, lambda n, c: None),
                             [("TTL", null)])
            self.assertEqual(m.map_destroy(mem, reg), [("TTL", False)])


class CensusTests(unittest.TestCase):
    def test_census_constants(self):
        self.assertEqual(m.MAP_LEA_SITES, (0x61F9234, 0x620B516))
        self.assertEqual(m.STRING_HELPER_CALLS, 12)
        self.assertEqual(m.GETTER_CALLERS, (0x5FF88FC, 0x61F9420, 0x6206A3D))
        self.assertEqual(m.CTOR_CALLER, 0x61F9380)

    def test_fde_ranges(self):
        self.assertEqual(m.STATIC_INIT_FDE, (0x620B470, 0x620B57D))
        self.assertEqual(m.STRING_ASSIGN_FDE, (0x5F204E0, 0x5F205C3))
        self.assertEqual(m.MAP_DTOR_FDE, (0x620A500, 0x620A5BD))
        self.assertEqual(m.CTOR_FDE, (0x61F91B0, 0x61F9277))

    def test_no_inserter_result(self):
        # The packet's central result: the map has no inserter, so a
        # freshly initialized map replays zero libraries.
        mem = m.Memory()
        reg, _, _ = m.static_init(mem)
        self.assertEqual(reg.chain(), [])
        self.assertEqual(m.ctor_replay(reg, lambda n, c: None), [])


class NativeWidthExactnessTests(unittest.TestCase):
    def test_exact_reads(self):
        mem = m.Memory()
        for make in (lambda: mem.alloc(True),
                     lambda: mem.free(1.0, 8),
                     lambda: mem.put(True, 0, 1),
                     lambda: m.string_assign(mem, 0x1000, b"name"),
                     lambda: m.string_assign(mem, True, "name"),
                     lambda: m.RegistrarMap(mem, addr=1.0)):
            with self.assertRaises(ValueError):
                make()
        reg, _strings, _atexit = m.static_init(mem)
        reg._set(m.MAP_BUCKET_COUNT, True)
        self.assertFalse(reg.is_empty_state())
        with self.assertRaises(ValueError):
            m.map_destroy(mem, reg)

    def test_wide_address_and_atomic_destroy(self):
        mem = m.Memory()
        # Address arithmetic wraps: 2^64-8 + 8 is the field at 0.
        mem.put((1 << 64) - 8, 8, "wrapped")
        self.assertEqual(mem.get(0, 0), "wrapped")
        # A wide node address stores under its normalized form.
        addr = mem.alloc(m.NODE_SIZE)
        node = m.RegistrarNode(mem, addr + (1 << 64), "TTL", None)
        self.assertEqual(node.addr, addr)
        self.assertEqual(mem.get(addr, m.NODE_NXT), None)
        # Unset string fields read as None, like ptr.
        fresh = m.StdString(mem, 0x2000)
        self.assertIsNone(fresh.length)
        self.assertIsNone(fresh.capacity)
        # A cyclic chain refuses before any manager runs.
        reg, _s, _a = m.static_init(mem)
        calls = []
        a1 = mem.alloc(m.NODE_SIZE)
        m.RegistrarNode(mem, a1, "one",
                        lambda *args: calls.append(args))
        reg._set(m.MAP_BEFORE_BEGIN, a1)
        mem.put(a1, m.NODE_NXT, a1)
        with self.assertRaises(ValueError):
            m.map_destroy(mem, reg)
        self.assertEqual(calls, [])
        self.assertIn(a1, mem.cells)


class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del memory.ops crashed alloc()/free() with AttributeError
        # only after next_addr/cells had already moved; del
        # map.addr crashed _get() raw.
        mem = m.Memory()
        del mem.ops
        with self.assertRaises(ValueError):
            mem.alloc(0x20)
        self.assertEqual(mem.cells, {})
        self.assertEqual(mem.next_addr, 0x1000000)
        mem = m.Memory()
        addr = mem.alloc(0x20)
        del mem.ops
        with self.assertRaises(ValueError):
            mem.free(addr, 0x20)
        self.assertIn(addr, mem.cells)
        reg = m.RegistrarMap(m.Memory())
        del reg.addr
        with self.assertRaises(ValueError):
            reg._get(0)
        mem = m.Memory()
        addr = mem.alloc(0x20)
        mem.put(addr, 0, 0x1122334455667788)
        self.assertEqual(mem.get(addr, 0), 0x1122334455667788)
        mem.free(addr, 0x20)
        self.assertNotIn(addr, mem.cells)

    def test_respelled_fields_refuse_before_mutating(self):
        # A str-subclass key hash-equal to a field name is not
        # that field: respelled fields refuse like deleted ones,
        # before any state moves; exact objects are unchanged.
        class _Resp(str):
            pass

        def _respell(obj, field):
            obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

        mem = m.Memory()
        _respell(mem, "ops")
        with self.assertRaises(ValueError):
            mem.alloc(0x20)
        self.assertEqual(mem.cells, {})
        self.assertEqual(mem.next_addr, 0x1000000)
        mem = m.Memory()
        addr = mem.alloc(0x20)
        _respell(mem, "ops")
        with self.assertRaises(ValueError):
            mem.free(addr, 0x20)
        self.assertIn(addr, mem.cells)
        reg = m.RegistrarMap(m.Memory())
        _respell(reg, "addr")
        with self.assertRaises(ValueError):
            reg._get(0)
        mem = m.Memory()
        addr = mem.alloc(0x20)
        mem.put(addr, 0, 0x1122334455667788)
        self.assertEqual(mem.get(addr, 0), 0x1122334455667788)
        mem.free(addr, 0x20)
        self.assertNotIn(addr, mem.cells)


if __name__ == "__main__":
    unittest.main()
