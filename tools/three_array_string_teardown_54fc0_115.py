"""Python model of the node #115 three-array string teardown routine
at 0x5d54fc0 (RE-001 work item).

The routine frees, in order, three vectors of 32-byte strings held in
one holder:

  vector A: begin +0x50, end +0x58, capacity end +0x60
  vector B: begin +0x38, end +0x40, capacity end +0x48
  vector C: begin +0x08, end +0x10, capacity end +0x18

For each element, a data pointer equal to the element's own +0x10
address means a short string (inline buffer) and frees nothing; any
other data pointer is freed with the sized delete using capacity + 1
(the heap allocation size including the terminating NUL). After a
vector's elements, its buffer is freed with (begin, capacity end
minus begin) unless begin is null. The routine writes nothing back
to the holder.

A vector is a ``(begin_present, elements, capacity_bytes)`` triple
where ``begin_present`` is False for a null vector, ``elements`` is a
list of ``(is_heap, capacity)`` pairs (``capacity`` ignored for short
strings), and ``capacity_bytes`` is the allocated buffer size. A free
is recorded as ``("elem", vector, index, size)`` or
``("buffer", vector, size)``.
"""

VECTORS = ("A", "B", "C")


MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width, at its read site."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def teardown(holder):
    """Simulate the routine and return the ordered list of frees."""
    if type(holder) is not dict or set(holder) != set(VECTORS) or any(
            type(key) is not str for key in holder):
        # The holder carries exactly the A/B/C vector fields: a
        # dropped field is a deleted modelled field (refuse with
        # ValueError, not a raw KeyError part-way through the frees),
        # an extra field would be a vector silently never freed, and
        # a str-subclass key aliases the field it equals.
        raise ValueError("holder is not an exact A/B/C map")
    # The three vectors are distinct holder fields with
    # distinct buffers: one elements list (or one whole
    # vector triple) spelled in two live vectors was torn
    # down twice, freeing each heap element and the buffer
    # twice. Refuse the alias before any free is reported;
    # distinct lists with equal elements stay legitimate,
    # as does a shared empty list under a null begin.
    live = [(name, holder[name]) for name in VECTORS
            if type(holder[name]) is tuple
            and len(holder[name]) == 3
            and holder[name][0] is True
            and type(holder[name][1]) is list]
    for index, (name, vector) in enumerate(live):
        for other, ovector in live[index + 1:]:
            if vector is ovector or (
                    vector[1] and vector[1] is ovector[1]):
                raise ValueError(
                    "vectors %s and %s alias one buffer"
                    % (name, other))
    frees = []
    for name in VECTORS:
        vector = holder[name]
        if type(vector) is not tuple or len(vector) != 3:
            raise ValueError(
                "vector %s is not a (begin_present, elements, "
                "capacity_bytes) triple" % name)
        begin_present, elements, capacity_bytes = vector
        if type(begin_present) is not bool:
            raise ValueError(
                "vector %s begin_present is not a bool" % name)
        if type(elements) is not list:
            raise ValueError(
                "vector %s elements is not a list" % name)
        if not begin_present:
            if elements:
                raise ValueError(f"vector {name}: null begin with elements")
            continue
        for index, element in enumerate(elements):
            if type(element) is not tuple or len(element) != 2:
                raise ValueError(
                    "vector %s element is not an (is_heap, capacity) "
                    "pair" % name)
            is_heap, capacity = element
            if type(is_heap) is not bool:
                raise ValueError(
                    "vector %s is_heap is not a bool" % name)
            if is_heap:
                # Short-string capacity is never read; the heap
                # sized delete takes (capacity + 1) modulo 2**64.
                size = (_qword("capacity", capacity) + 1) & MASK64
                frees.append(("elem", name, index, size))
        frees.append(("buffer", name,
                      _qword("capacity_bytes", capacity_bytes)))
    return frees
