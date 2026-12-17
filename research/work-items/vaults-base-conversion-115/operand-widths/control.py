"""Flip the offset-tag comparison in the static evaluator only."""
import sys
sys.path.insert(0, "tools")
import vault_base_conversion115 as target

image = target.load_image()
case = target.Case("tag", "deque", [(10000, target.row_value(1, 13, 7, -3))],
                   [101], flag=1, mode=1, start=5, cap=2)
original = target.run_case(target.Harness(image), case)
changed = target.run_case(target.Harness(image, {0x448b860: 0}), case)
print("tag immediate 1 -> 0", original, changed)
assert original != changed and original[0][0] == changed[0][0] == "ok"
