"""RE-001 #3914. Rounded position cutoff in the #115 class-zero maximum."""
from accounting import Accounting, MAX, POOL, POS, SCALE, SHA, cpu, require


def replay(image):
    original, rebuilt = Accounting(image), Accounting(image, True)
    for weight in (None, SCALE // 2):
        for debt in (False, True):
            for quantity in (MAX // 100 - 1, MAX // 100, MAX // 100 + 1):
                def prepare(mem):
                    mem.write(POOL + 24, 8, 100)
                    mem.write(POS + (16 if debt else 32), 8, quantity)

                args = (3, None, 100, MAX // 100, 1000, SCALE, 100, MAX, MAX, weight)
                result = original.trial(*args, prepare=prepare)
                require(result == rebuilt.trial(*args, prepare=prepare), "caller disagreement")
                tag, code, _, _, bases, attempts, visits, _ = result
                require(tag == 3 and 0x434f790 in visits, "class zero path")
                if quantity < MAX // 100:
                    maximum = 100 if debt else 1000
                    require(bases == [maximum]*3 and attempts == [maximum, 99*maximum//100,
                                                                  90*maximum//100], "attempts")
                else:
                    require(code == 7 and bases == [-7]*3 and not attempts, "maximum failure")
                print(weight, "debt" if debt else "supply", quantity, code, bases, attempts)


if __name__ == "__main__":
    print("node #115", SHA)
    replay(cpu.load_image(expected=SHA))
