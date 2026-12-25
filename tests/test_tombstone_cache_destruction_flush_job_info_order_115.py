"""FlushJobInfo destruction order (0x5ecd650), node #115.

Grounded in research/work-items/RE-001-tombstone-cache-destruction-115/
flushjobinfo-dtor-5ecd650.objdump.txt: members are destroyed in reverse
offset order -- vector, maps, strings, then the sized delete.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import tombstone_cache_destruction_115 as m

# The string members the destructor disposes, by ascending offset.
STRINGS = ["+0x8", "+0x28", "+0x140", "+0x160", "+0x180", "+0x1a0",
           "+0x1c0", "+0x1e0", "+0x200", "+0x220", "+0x240", "+0x260",
           "+0x280", "+0x2a0"]
MAPS = ["+0x2d0", "+0x300"]


def test_flush_job_info_destruction_order():
    info = {"strings": list(STRINGS), "maps": list(MAPS), "vector_len": 2}
    expected = [
        "destroy_vector_element:0",   # 0x5ecd66b: mov 0x328(%rbp),%rbx
        "destroy_vector_element:1",   # 0x5ecd694: add $0x38,%rbx
        "erase_map:+0x300",           # 0x5ecd6c4: mov 0x300(%rbp),%rbx
        "erase_map:+0x2d0",           # 0x5ecd730: mov 0x2d0(%rbp),%rbx
        "dispose_string:+0x2a0",      # 0x5ecd798
        "dispose_string:+0x280",      # 0x5ecd7bb
        "dispose_string:+0x260",      # 0x5ecd7de
        "dispose_string:+0x240",      # 0x5ecd801
        "dispose_string:+0x220",      # 0x5ecd824
        "dispose_string:+0x200",      # 0x5ecd847
        "dispose_string:+0x1e0",      # 0x5ecd86a
        "dispose_string:+0x1c0",      # 0x5ecd88d
        "dispose_string:+0x1a0",      # 0x5ecd8b0
        "dispose_string:+0x180",      # 0x5ecd8d3
        "dispose_string:+0x160",      # 0x5ecd8f6
        "dispose_string:+0x140",      # 0x5ecd919
        "dispose_string:+0x28",       # 0x5ecd93c
        "dispose_string:+0x8",        # 0x5ecd956
        "delete_0x340",               # 0x5ecd974: mov $0x340,%esi
    ]
    actual = m.destroy_flush_job_info(info)
    assert actual == expected, actual
    # The caller's member lists are read, not reordered in place.
    assert info["strings"] == STRINGS and info["maps"] == MAPS


if __name__ == "__main__":
    test_flush_job_info_destruction_order()
    print("flush job info destruction order tests passed")
