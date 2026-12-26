#!/usr/bin/env python3
"""Self-check for this work item.  Usage (from the repository root):
    python3 research/work-items/RE-001-compaction-data-row-115/verify.py

Checks, in order (fails fast with a named check):
  1. artifact digest: work/hl-node-115.bin matches provenance/artifacts.json
  2. manifest: every packet file's SHA-256 matches MANIFEST.sha256
  3. excerpt regeneration: fresh objdump output is byte-for-byte the
     committed excerpt (the re-shipped label_assign excerpt was
     regenerated with the same command and diffed byte-for-byte against
     the source packet)
  4. excerpt bytes: every instruction line's bytes match the raw binary
     at the mapped file offset (program-header mapping)
  5. FDE lines: every line of frames.txt appears in a fresh readelf dump
  6. census: a fresh census run reproduces callers.tsv and relocations.txt
  7. records + spot check: the JSON parses and the spot-check block is
     rebuilt independently from the recorded format, column order and
     rendered strings (not by calling the model), and the model
     reproduces the same row
  8. model tests: tests/test_compaction_data_row_115.py exits 0
  9. literals: the pinned .rodata format/label/throw strings and the
     pinned doubles match the raw binary
 10. column order: re-derived from main.txt — the 14 map::at calls,
     the 7 inlined lower_bound + equality lookups, the 8 xmm varargs
     and the 13 stack varargs in reverse push order must give
     [label, 1..21]
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "work" / "hl-node-115.bin"
PACKET = HERE

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import census as census_mod
import compaction_data_row_115 as model
import export_excerpts as export_mod

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + detail if detail else ""))
    if not ok:
        FAILURES.append(name)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_segments(data):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _f, p_offset, p_vaddr, _p, p_filesz, _m, _a = \
            struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            loads.append((p_offset, p_vaddr, p_filesz))
    return loads


def vaddr_to_offset(loads, vaddr, size):
    for p_offset, p_vaddr, p_filesz in loads:
        if p_vaddr <= vaddr and vaddr + size <= p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


INSTR_RE = re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]+?)(?:\t|$)")
ADDR_RE = re.compile(r"^\s+([0-9a-f]+):")
ESI_KEY_RE = re.compile(r"mov\s+\$0x([0-9a-f]+),%esi")
AT_CALL_RE = re.compile(r"call\s+5eebac0\b")
AT_DOUBLE_RE = re.compile(r"movsd\s+\(%rax\),%(xmm[0-9]+)")
STORE_DBL_RE = re.compile(r"movsd\s+%(xmm[0-9]+),(?:0x([0-9a-f]+))?\(%rsp\)")
CVT64_RE = re.compile(r"cvttsd2si\s+\(%rax\),%rsi")
CVT64_XMM_RE = re.compile(r"cvttsd2si\s+%xmm[0-9]+,%rsi")
CVT32_RE = re.compile(r"cvttsd2si\s+\(%rax\),%eax")
STORE_INT_RE = re.compile(r"mov\s+%eax,(?:0x([0-9a-f]+))?\(%rsp\)")
LEA_SLOT_RE = re.compile(r"lea\s+(?:0x([0-9a-f]+))?\(%rsp\),%(r1[234])")
MOV_REG_RDI_RE = re.compile(r"mov\s+%(r1[234]),%rdi")
FMT_CALL_RE = re.compile(r"call\s+(61d0940|61d0ba0)\b")
FIND_CHECK_RE = re.compile(r"cmpl\s+\$0x([0-9a-f]+),0x20\(%r[a-z0-9]+\)")
FIND_JG_RE = re.compile(
    r"jg\s+5eed(d18|d37|d56|c90|cb3|cd6|cf9)\b")
FIND_LOOP_RE = re.compile(r"cmpl\s+\$0x([0-9a-f]+),0x20\(%r[a-z0-9]+\)")
FIND_RESULT_RE = re.compile(r"movsd\s+0x28\(%r[a-z0-9]+\),%(xmm[0-9]+)")
FIND_CVT_RE = re.compile(r"cvttsd2si\s+0x28\(%r[a-z0-9]+\),%([a-z0-9]+)")
LOAD_RE = re.compile(r"mov\s+(?:0x([0-9a-f]+))?\(%rsp\),%([a-z0-9]+)")
XMM_LOAD_RE = re.compile(
    r"movsd\s+(?:0x([0-9a-f]+))?\(%rsp\),%(xmm[0-9]+)")
PUSH_MEM_RE = re.compile(r"push\s+(?:0x([0-9a-f]+))?\(%rsp\)")
PUSH_REG_RE = re.compile(r"push\s+%([a-z0-9]+)")
MOV_DEREF_R9_RE = re.compile(r"mov\s+\(%rax\),%r9")
SNPRINTF_RE = re.compile(r"call\s+63f0f30\b")
SUB_RSP_RE = re.compile(r"sub\s+\$0x8,%rsp")
FMT_CONV_RE = re.compile(r"%([-0-9.]+)([sdif])")
REG64 = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
         "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
         "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
         "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15"}


def reg64(name):
    """Normalize a register name to its 64-bit form (eax -> rax)."""
    return REG64.get(name, name)


def parse_main():
    """(addr, text) pairs for the instruction lines of main.txt."""
    lines = []
    for line in (PACKET / "main.txt").read_text().splitlines():
        m = ADDR_RE.match(line)
        if m:
            lines.append((int(m.group(1), 16), line))
    return lines


def derive_vararg_order():
    """Re-derive the row's vararg order from main.txt.

    Returns (order, detail) where order is ["label", 1..21] in format
    order, or (None, reason) on failure.
    """
    lines = parse_main()
    # lea 0xS(%rsp),%r12/%r13/%r14 assignments (string temporaries).
    lea_slots = {}
    for _addr, text in lines:
        m = LEA_SLOT_RE.search(text)
        if m:
            lea_slots[m.group(2)] = int(m.group(1), 16) if m.group(1) else 0
    # Lookup definitions: key -> ("slot", S) | ("reg", r) | ("str", S).
    # at() calls use the nearest preceding `mov $key,%esi`; inlined
    # finds use the check constant of the `cmpl $key` + `jg <throw>`
    # pair (the loop compares against key-1 with jle, i.e.
    # lower_bound(key)).
    slot_to_key = {}
    reg_to_key = {}
    str_to_key = {}
    # Register -> key for the cvttsd2si conversions the inlined finds
    # feed into the push phase (key 1's conversion happens mid-phase,
    # after %eax was reused for key 16, so the push-phase scan must
    # re-apply it when it reaches the instruction).
    cvt_reg_to_key = {}
    n_at = n_find = 0
    for i, (addr, text) in enumerate(lines):
        if AT_CALL_RE.search(text):
            key = None
            for j in range(i - 1, max(-1, i - 12), -1):
                m = ESI_KEY_RE.search(lines[j][1])
                if m:
                    key = int(m.group(1), 16)
                    break
            if key is None:
                return None, "at() call at %#x has no esi key" % addr
            n_at += 1
            done = False
            for j in range(i + 1, min(len(lines), i + 10)):
                t = lines[j][1]
                if CVT64_RE.search(t) or CVT64_XMM_RE.search(t):
                    for k in range(j + 1, min(len(lines), j + 8)):
                        if FMT_CALL_RE.search(lines[k][1]):
                            reg = None
                            for q in range(k - 1, max(-1, k - 6), -1):
                                m3 = MOV_REG_RDI_RE.search(lines[q][1])
                                if m3:
                                    reg = m3.group(1)
                                    break
                            if reg is None or reg not in lea_slots:
                                return None, (
                                    "fmt call at %#x has no rdi slot"
                                    % lines[k][0])
                            str_to_key[lea_slots[reg]] = key
                            done = True
                            break
                    break
                m = AT_DOUBLE_RE.search(t)
                if m:
                    xmm = m.group(1)
                    found = False
                    for k in range(j + 1, min(len(lines), j + 4)):
                        m2 = STORE_DBL_RE.search(lines[k][1])
                        if m2 and m2.group(1) == xmm:
                            slot = int(m2.group(2), 16) if m2.group(2) else 0
                            slot_to_key[slot] = key
                            done = True
                            found = True
                            break
                    if found:
                        break
                    # no store follows: the double is consumed by a
                    # conversion (key 3's u64 path) — keep scanning.
                    continue
                if CVT32_RE.search(t):
                    for k in range(j + 1, min(len(lines), j + 4)):
                        m2 = STORE_INT_RE.search(lines[k][1])
                        if m2:
                            slot = int(m2.group(1), 16) if m2.group(1) else 0
                            slot_to_key[slot] = key
                            done = True
                            break
                    break
            if not done:
                return None, "at() call at %#x has no result" % addr
            continue
        m = FIND_CHECK_RE.search(text)
        if m and i + 1 < len(lines) and FIND_JG_RE.search(lines[i + 1][1]):
            key = int(m.group(1), 16)
            loop_ok = any(
                FIND_LOOP_RE.search(lines[j][1])
                and int(FIND_LOOP_RE.search(lines[j][1]).group(1), 16)
                == key - 1
                for j in range(max(0, i - 40), i))
            if key == 1:
                loop_ok = loop_ok or any(
                    "test" in lines[j][1] and "%r9d" in lines[j][1]
                    for j in range(max(0, i - 40), i))
            if not loop_ok:
                return None, "find at %#x has no key-1 loop constant" % addr
            n_find += 1
            done = False
            # The result can sit up to ~18 lines past the check: the
            # key-1 conversion happens inside the push phase, after
            # several pushes (0x5eedbb0 vs the check at 0x5eedb61).
            for j in range(i + 2, min(len(lines), i + 25)):
                t = lines[j][1]
                m2 = FIND_RESULT_RE.search(t)
                if m2:
                    xmm = m2.group(1)
                    for k in range(j + 1, min(len(lines), j + 4)):
                        m3 = STORE_DBL_RE.search(lines[k][1])
                        if m3 and m3.group(1) == xmm:
                            slot = int(m3.group(2), 16) if m3.group(2) else 0
                            slot_to_key[slot] = key
                            done = True
                            break
                    break
                m2 = FIND_CVT_RE.search(t)
                if m2:
                    reg_to_key[reg64(m2.group(1))] = key
                    cvt_reg_to_key[reg64(m2.group(1))] = key
                    done = True
                    break
            if not done:
                return None, "find at %#x has no result" % addr
    if n_at != 14 or n_find != 7:
        return None, "expected 14 at() + 7 finds, got %d + %d" % (n_at, n_find)
    if len(slot_to_key) + len(reg_to_key) + len(str_to_key) != 21:
        return None, "expected 21 lookup results, got slots=%s regs=%s strs=%s" % (
            sorted(slot_to_key), sorted(reg_to_key), sorted(str_to_key))
    # String temporaries: r15 holds the 0xe0 string's data pointer
    # (loaded at 0x5eed779), r8 holds the 0xa0 string's data pointer
    # (loaded at 0x5eedacf); the 0xc0 string's data pointer is stored
    # at slot 0x18 (0x5eed7a7).
    for slot, key in str_to_key.items():
        if slot == 0xE0:
            reg_to_key["r15"] = key
        elif slot == 0xA0:
            reg_to_key["r8"] = key
        elif slot == 0xC0:
            slot_to_key[0x18] = key
        else:
            return None, "unexpected string slot %#x" % slot
    # Push phase: simulate rsp from the `sub $0x8,%rsp` (0x5eedb6b)
    # until the snprintf call; each push reads a slot at the pre-push
    # rsp or a register.
    push_keys = []
    xmm_to_key = {}
    label_ok = False
    rsp = 0
    started = False
    for addr, text in lines:
        if addr < 0x5EEDB6B:
            continue
        if SNPRINTF_RE.search(text):
            break
        started = True
        if SUB_RSP_RE.search(text):
            rsp -= 8
            continue
        m = XMM_LOAD_RE.search(text)
        if m:
            slot = rsp + (int(m.group(1), 16) if m.group(1) else 0)
            if slot not in slot_to_key:
                return None, "xmm load of unknown slot %#x" % slot
            xmm_to_key[m.group(2)] = slot_to_key[slot]
            continue
        # A cvttsd2si mid-phase re-targets a register: key 1's
        # conversion at 0x5eedbb0 sets %eax after %eax was reused for
        # key 16, so re-apply the find's register mapping here.
        m = FIND_CVT_RE.search(text)
        if m and reg64(m.group(1)) in cvt_reg_to_key:
            reg_to_key[reg64(m.group(1))] = cvt_reg_to_key[reg64(m.group(1))]
            continue
        m = LOAD_RE.search(text)
        if m:
            # A load into %rdi is the snprintf destination-pointer
            # setup (mov 0x90(%rsp),%rdi reads slot 0x20, the saved
            # out pointer), not a vararg.
            if reg64(m.group(2)) == "rdi":
                continue
            slot = rsp + (int(m.group(1), 16) if m.group(1) else 0)
            if slot == 0x28:
                reg_to_key[reg64(m.group(2))] = "label_ptr"
            elif slot in slot_to_key:
                reg_to_key[reg64(m.group(2))] = slot_to_key[slot]
            else:
                return None, "push-phase load of unknown slot %#x" % slot
            continue
        if MOV_DEREF_R9_RE.search(text):
            if reg_to_key.get("rax") != "label_ptr":
                return None, "mov (%rax),%r9 without label_ptr in rax"
            reg_to_key["r9"] = "label"
            label_ok = True
            continue
        m = PUSH_MEM_RE.search(text)
        if m:
            slot = rsp + (int(m.group(1), 16) if m.group(1) else 0)
            if slot not in slot_to_key:
                return None, "push of unknown slot %#x" % slot
            push_keys.append(slot_to_key[slot])
            rsp -= 8
            continue
        m = PUSH_REG_RE.search(text)
        if m:
            if reg64(m.group(1)) not in reg_to_key:
                return None, "push of unknown register %s" % m.group(1)
            push_keys.append(reg_to_key[reg64(m.group(1))])
            rsp -= 8
            continue
    if not started or len(push_keys) != 13:
        return None, "expected 13 pushes, got %d" % len(push_keys)
    if len(xmm_to_key) != 8:
        return None, "expected 8 xmm varargs, got %d" % len(xmm_to_key)
    if not label_ok or reg_to_key.get("r9") != "label":
        return None, "no mov (%rax),%r9 for the label vararg"
    # Assign conversions in format order: %f takes xmm0..xmm7 then
    # stack args; %d/%s takes r9 (label) then stack args.
    fmt = json.loads((PACKET / "records.json").read_text())["formats"]["row"]["format"]
    stack_args = list(reversed(push_keys))
    si = 0
    order = []
    for m in FMT_CONV_RE.finditer(fmt):
        kind = m.group(2)
        if kind == "f":
            # count the %f conversions seen so far
            n_f = sum(1 for c in FMT_CONV_RE.finditer(fmt[:m.start()])
                      if c.group(2) == "f")
            if n_f < 8:
                order.append(xmm_to_key["xmm%d" % n_f])
            else:
                order.append(stack_args[si])
                si += 1
        else:
            if not order:
                order.append("label")
            else:
                order.append(stack_args[si])
                si += 1
    if si != len(stack_args):
        return None, "stack args left over: %d of %d" % (si, len(stack_args))
    return order, "at=%d finds=%d pushes=%d xmm=%d" % (
        n_at, n_find, len(push_keys), len(xmm_to_key))


def rebuild_spot_check(records):
    """Rebuild the spot-check row from records.json alone (no model).

    Walks the recorded row format conversion by conversion, keeping
    the literal text between conversions (spaces, the '/' between
    keys 1 and 2, the trailing newline), and renders each conversion
    from the per-key format with the recorded input values: the label
    for the first %s, int truncation for %d, the recorded rendered
    strings for %s, and the recorded doubles for %f.
    """
    spot = records["model_spot_check"]
    metrics = {int(k): v for k, v in spot["input"]["metrics"].items()}
    rendered = spot["input"]["rendered_strings"]
    fmt = records["formats"]["row"]["format"]
    cols = records["columns"]["per_key"]
    assert [c["key"] for c in cols] == list(range(1, 22))
    values = [spot["input"]["label"]]
    for c in cols:
        if c["format"].endswith("s"):
            values.append(rendered[str(c["key"])])
        elif c["format"].endswith("d"):
            values.append(int(metrics[c["key"]]))
        else:
            values.append(metrics[c["key"]])
    out = []
    pos = 0
    vi = 0
    for m in FMT_CONV_RE.finditer(fmt):
        out.append(fmt[pos:m.start()])
        out.append(m.group(0) % values[vi])
        vi += 1
        pos = m.end()
    out.append(fmt[pos:])
    assert vi == len(values), "format has %d conversions, %d values" % (
        vi, len(values))
    return "".join(out)


EXPECTED_FRAMES_EXACT = ['00357228 0000000000000014 0035722c FDE cie=00000000 pc=0000000005eebac0..0000000005eebb14', '003572c0 0000000000000038 003572c4 FDE cie=00000000 pc=0000000005eebd00..0000000005eebde3', '00357658 000000000000004c 0035765c FDE cie=00000000 pc=0000000005eed0a0..0000000005eed161', '00357ae8 000000000000004c 00357aec FDE cie=00000000 pc=0000000005ef1630..0000000005ef1d33', '00362220 0000000000000030 00362224 FDE cie=00000000 pc=0000000005fcebc0..0000000005fcec41', '00377a00 0000000000000038 00377a04 FDE cie=00000000 pc=00000000061d0940..00000000061d0b91', '00377a3c 0000000000000038 00377a40 FDE cie=00000000 pc=00000000061d0ba0..00000000061d0d96', '00743a0c 000000000000008c 000137e0 FDE cie=00730230 pc=0000000005eed6f0..0000000005eedd9e', '0074467c 0000000000000080 00014450 FDE cie=00730230 pc=0000000005ef66e0..0000000005ef8049']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'behavior': {'canary': 'stack canary at rsp+0x108, checked before return; __stack_chk_fail at 0x5eedd75 on mismatch', 'int_conversions': 'keys 1, 2 and 16 are truncated to 32-bit int with cvttsd2si to a 32-bit register (0x5eedbb0 %eax, 0x5eedb24 %edx, 0x5eed823 %eax); NaN, infinities and out-of-range doubles yield INT32_MIN. Keys 18 and 19 are truncated to 64-bit long (cvttsd2si %rsi at 0x5eed767/0x5eed786) for the integer formatter; key 3 is truncated to 64-bit long for the human-size formatter.', 'int_formatter': '0x61d0940 formats a long as "%li" (|n| <= 9999), "%liK" (n/1000, |n| <= 9999999), "%liM" (n/1e6, |n| <= 9999999999), "%liG" (n/1e9), with truncating signed division by magic multiply (0x20c49ba5e353f7cf>>7, 0x431bde82d7b634db>>18, 0x112e0be826d694b3>>26; verified equal to truncating division on 20000 random values per band). INT64_MIN takes the plain path (its absolute value stays negative, which is <= 9999 signed).', 'label_argument': 'the row\'s first %s is *(rsi): the caller passes a std::string whose data pointer is its first qword. The four observed calls pass "L" + decimal(level), "Sum", "Int", and a priority name (Bottom/Low/High/User/Invalid).', 'output': "one data row written into the caller's character buffer (the big dump caller's stack buffer at rsp+0x4c0, 2024 bytes) with a single __snprintf_chk call on a 2000-byte budget (maxlen 0x7d0, flag 2, slen -1); the caller appends the buffer to its output string with string::append(const char*) after each call.", 'size_conversion': 'key 3 (SizeBytes) is converted to an unsigned long before the human-size call: below 2**63 plain cvttsd2si; at or above 2**63 subtract 2**63, convert, and flip bit 63 (0x5eedc70: subsd, cvttsd2si, btc $0x3f). NaN takes the plain path and yields INT64_MIN; value >= 2**64 yields 0 after the bit flip; a negative long reaches the human-size formatter as its unsigned bit pattern.', 'snprintf_budget': 'one __snprintf_chk call (0x5eedc20) with maxlen 2000: it writes at most 1999 characters plus the terminating NUL and reports the would-be length. The row\'s fixed widths sum to 192 characters including the newline when the human-size string fits its %8s field; a longer size string (e.g. "117.74 MB", 9 characters) makes the row longer.', 'throw': 'any looked-up key missing from the double map throws __throw_out_of_range("map::at") at 0x4408a7, either from the accessor 0x5eebac0 or from one of the seven inlined finds\' jumps to the throw blocks (0x5eedd18, 0x5eedd37, 0x5eedd56, 0x5eedc90, 0x5eedcb3, 0x5eedcd6, 0x5eedcf9).'}, 'bounded_question': "What does the node #115 compaction-stats per-level data-row formatter (0x5eed6f0) write into the caller's buffer for one map<int, double>, in what order do its 22 fields come from the map, and which four call sites in the big dump caller drive it?", 'callers': [{'label': '"L" + decimal(level) (digit-pair table at rsp+0x3f0; "L" inserted at position 0 by _M_replace at 0x5ef6b64 with the literal at 0x43e67d)', 'map': "the level's inner map<int, double> at node+0x28 in the outer map the filler 0x5ef1fa0 rebuilt at rsp+0x90; the loop runs level 0..(owner+0x778)-1 and skips levels with no outer-map node", 'site': '0x5ef6b84'}, {'label': '"Sum" (literal at 0x43f948, assigned by label_assign 0x5eebd00 at 0x5ef6dfb)', 'map': 'the Sum inner map at node+0x28 for key -1 in the same outer map; if the key is absent the caller creates the node with node_create 0x5eed0a0 at 0x5ef722b and prints the row anyway (the created inner map is empty, so the formatter would throw map::at on key 21 -- see unknowns)', 'site': '0x5ef6e09'}, {'label': '"Int" (literal at 0x441a38, assigned by label_assign 0x5eebd00 at 0x5ef7064)', 'map': "a fresh inner map built at rsp+0xc0 by outer_insert 0x5ef1630 at 0x5ef70d0 from the 192-byte priority-aggregate struct at rsp+0x1f0 (computed by the vectorized block at 0x5ef6e47..0x5ef7050, including a ratio divsd at 0x5ef704c); the struct's contents are not pinned here", 'site': '0x5ef70de'}, {'label': 'priority name from priority_name 0x5fcebc0 at 0x5ef72cd: key 0 "Bottom" (0x44fd1a), 1 "Low" (0x43a5d9), 2 "High" (0x4409fd), 3 "User" (0x4487bb), else "Invalid" (0x432082)', 'map': "the priority's inner map at node+0x28 in the priority outer map at rsp+0xc0 (built by the sibling 0x5ef1d60 at 0x5ef7180); the loop runs priority keys from 0 while the owner bounds at 0x150/0x158(%r12) allow; a missing key is created with node_create 0x5eed0a0 at 0x5ef72ba and the row is printed anyway (same empty-map throw note as the Sum site)", 'site': '0x5ef72dd'}], 'columns': {'count': 22, 'derivation': "The 14 map::at (accessor 0x5eebac0) calls pin keys 21, 20, 19, 18, 16, 14, 13, 10, 9, 7, 6, 5, 4, 3. The 7 inlined lower_bound + equality lookups pin keys 17, 15, 12, 11, 8, 2, 1: each loop compares against key-1 with jle (lower_bound(key)) and the check compares against key with jg to a throw block, so the accepted key is exactly the check constant (key 1's loop compares against 0 with test/jg). The 8 xmm varargs are keys 4..11 in order; the 13 stack varargs are pushed in reverse order, so the row order is the label (r9 = *(rsi)) followed by keys 1..21. verify.py re-derives this order from main.txt.", 'header_correspondence': 'The header row (PR #3180, format at 0x9572f8) has 21 columns: label + the pair map\'s SECOND strings for keys 1, 3..21. The data row has 22 fields: the %6d/%-3d pair (keys 1 and 2) shares the header\'s single "Files" column, and the other 19 metric fields sit under the header columns for keys 3..21. The header row is 192 characters including the newline.', 'order': ['label', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21], 'per_key': [{'format': '%6d', 'key': 1, 'name': 'NumFiles', 'result': 'cvttsd2si 0x28(%rsi),%eax at 0x5eedbb0 (32-bit), pushed last', 'source': 'inlined find: loop 0x5eedb30 (compare 0), check cmpl $0x1 at 0x5eedb61, jg 0x5eedcb3'}, {'format': '%-3d', 'key': 2, 'name': 'CompactedFiles', 'result': 'cvttsd2si 0x28(%rdi),%edx at 0x5eedb24 (32-bit), pushed as %rdx', 'source': 'inlined find: loop 0x5eedae0 (cmpl $0x1), check cmpl $0x2 at 0x5eedb1a, jg 0x5eedc90'}, {'format': '%8s', 'key': 3, 'name': 'SizeBytes', 'result': 'humansize string at rsp+0xa0 (r12); data pointer pushed as %r8', 'source': 'accessor call 0x5eeda9b (key 3), then the 2**63 branch at 0x5eedaac..0x5eedc7e and humansize call 0x5eedac6'}, {'format': '%5.1f', 'key': 4, 'name': 'Score', 'result': 'stack slot rsp+0x90, loaded into xmm0', 'source': 'accessor call 0x5eeda81 (key 4)'}, {'format': '%8.1f', 'key': 5, 'name': 'ReadGB', 'result': 'stack slot rsp+0x88, loaded into xmm1', 'source': 'accessor call 0x5eeda67 (key 5)'}, {'format': '%7.1f', 'key': 6, 'name': 'RnGB', 'result': 'stack slot rsp+0x80, loaded into xmm2', 'source': 'accessor call 0x5eeda4d (key 6)'}, {'format': '%8.1f', 'key': 7, 'name': 'Rnp1GB', 'result': 'stack slot rsp+0x78, loaded into xmm3', 'source': 'accessor call 0x5eeda36 (key 7)'}, {'format': '%9.1f', 'key': 8, 'name': 'WriteGB', 'result': 'stack slot rsp+0x70, loaded into xmm4', 'source': 'inlined find: loop 0x5eed9d8 (cmpl $0x7), check cmpl $0x8 at 0x5eeda19, jg 0x5eedd56'}, {'format': '%8.1f', 'key': 9, 'name': 'WnewGB', 'result': 'stack slot rsp+0x68, loaded into xmm5', 'source': 'accessor call 0x5eed9b5 (key 9)'}, {'format': '%9.1f', 'key': 10, 'name': 'MovedGB', 'result': 'stack slot rsp+0x60, loaded into xmm6', 'source': 'accessor call 0x5eed99e (key 10)'}, {'format': '%5.1f', 'key': 11, 'name': 'WriteAmp', 'result': 'stack slot rsp+0x58, loaded into xmm7', 'source': 'inlined find: loop 0x5eed940 (cmpl $0xa), check cmpl $0xb at 0x5eed981, jg 0x5eedcd6'}, {'format': '%8.1f', 'key': 12, 'name': 'ReadMBps', 'result': 'stack slot rsp+0x98, pushed', 'source': 'inlined find: loop 0x5eed8e0 (cmpl $0xb), check cmpl $0xc at 0x5eed921, jg 0x5eedcf9'}, {'format': '%8.1f', 'key': 13, 'name': 'WriteMBps', 'result': 'stack slot rsp+0x50, pushed', 'source': 'accessor call 0x5eed8b5 (key 13)'}, {'format': '%9.2f', 'key': 14, 'name': 'CompSec', 'result': 'stack slot rsp+0x48, pushed', 'source': 'accessor call 0x5eed89e (key 14)'}, {'format': '%17.2f', 'key': 15, 'name': 'CompMergeCPU', 'result': 'stack slot rsp+0x40, pushed', 'source': 'inlined find: loop 0x5eed840 (cmpl $0xe), check cmpl $0xf at 0x5eed881, jg 0x5eedd18'}, {'format': '%9d', 'key': 16, 'name': 'CompCount', 'result': '32-bit int at rsp+0x3c (mov %eax,0x3c(%rsp) at 0x5eed827), pushed as %rax', 'source': 'accessor call 0x5eed81e (key 16), cvttsd2si (%rax),%eax at 0x5eed823'}, {'format': '%8.3f', 'key': 17, 'name': 'AvgSec', 'result': 'stack slot rsp+0x30, pushed', 'source': 'inlined find: loop 0x5eed7c0 (cmpl $0x10), check cmpl $0x11 at 0x5eed801, jg 0x5eedd37'}, {'format': '%7s', 'key': 18, 'name': 'KeyIn', 'result': 'intfmt string at rsp+0xc0 (r13); data pointer stored at rsp+0x18 and pushed', 'source': 'accessor call 0x5eed781 (key 18), cvttsd2si (%rax),%rsi at 0x5eed786, intfmt call 0x5eed796'}, {'format': '%6s', 'key': 19, 'name': 'KeyDrop', 'result': 'intfmt string at rsp+0xe0 (r14); data pointer in r15 and pushed', 'source': 'accessor call 0x5eed75f (key 19), cvttsd2si (%rax),%rsi at 0x5eed767, intfmt call 0x5eed76c'}, {'format': '%9.1f', 'key': 20, 'name': 'RblobGB', 'result': 'stack slot rsp+0x10, pushed', 'source': 'accessor call 0x5eed748 (key 20)'}, {'format': '%9.1f', 'key': 21, 'name': 'WblobGB', 'result': 'stack slot rsp+0x08, pushed first', 'source': 'accessor call 0x5eed731 (key 21)'}]}, 'context_map': {'address': '0x6503a00', 'names_source': "the metric names (FIRST strings) and header display names (SECOND strings) are the global pair map's entries, keys 1..21, derived from the static initializer 0x5efbd80 and recorded in PR #3180's packet (research/work-items/RE-001-compaction-stats-header-115/records.json, pair_table); the row formatter itself never reads the pair map, it reads the per-level double map.", 'type': 'the formatter reads a std::map<int, double> (header 32 B at map+0x08: color, parent at +0x10, left, right; node count at +0x28; node key at +0x20, double value at +0x28)'}, 'formats': {'human_size': {'address': '0x4311e3', 'constants': {'1/1024': '0x459168', '1024.0': '0x4599e0'}, 'format': '%.2f %s', 'units': [{'address': '0x43b717', 'unit': 'KB'}, {'address': '0x43756a', 'unit': 'MB'}, {'address': '0x436386', 'unit': 'GB'}, {'address': '0x43a777', 'unit': 'TB'}]}, 'int_format': {'formats': [{'address': '0x43338f', 'format': '%li'}, {'address': '0x43c8b2', 'format': '%liK'}, {'address': '0x44b579', 'format': '%liM'}, {'address': '0x439651', 'format': '%liG'}]}, 'labels': [{'address': '0x43e67d', 'call_site': '0x5ef6b64 (_M_replace)', 'string': 'L'}, {'address': '0x43f948', 'call_site': '0x5ef6dfb', 'string': 'Sum'}, {'address': '0x441a38', 'call_site': '0x5ef7064', 'string': 'Int'}, {'address': '0x44fd1a', 'call_site': '0x5fcebc0 key 0', 'string': 'Bottom'}, {'address': '0x43a5d9', 'call_site': '0x5fcebc0 key 1', 'string': 'Low'}, {'address': '0x4409fd', 'call_site': '0x5fcebc0 key 2', 'string': 'High'}, {'address': '0x4487bb', 'call_site': '0x5fcebc0 key 3', 'string': 'User'}, {'address': '0x432082', 'call_site': '0x5fcebc0 else', 'string': 'Invalid'}], 'row': {'address': '0x96c040', 'format': '%4s %6d/%-3d %8s %5.1f %8.1f %7.1f %8.1f %9.1f %8.1f %9.1f %5.1f %8.1f %8.1f %9.2f %17.2f %9d %8.3f %7s %6s %9.1f %9.1f\n'}, 'throw_string': {'address': '0x4408a7', 'string': 'map::at'}, 'u64_threshold': {'address': '0x459360', 'value': 9.223372036854776e+18}}, 'model_spot_check': {'expected': '  L0      7/3   117.74 MB   1.5      2.2     0.5     10.0       0.1    100.0       3.1   2.0    500.0    250.5     12.35              0.00        42    0.333    123K   9999       7.8       0.0\n', 'input': {'label': 'L0', 'metrics': {'1': 7.0, '10': 3.14159, '11': 2.0, '12': 500.0, '13': 250.5, '14': 12.345, '15': 0.001, '16': 42.0, '17': 0.333333, '18': 123456.0, '19': 9999.0, '2': 3.0, '20': 7.75, '21': 0.0, '3': 123456789.0, '4': 1.5, '5': 2.25, '6': 0.5, '7': 10.0, '8': 0.125, '9': 100.0}, 'rendered_strings': {'18': '123K', '19': '9999', '3': '117.74 MB'}}}, 'routine': {'accessor': {'address': '0x5eebac0', 'callers_inside_formatter': ['0x5eed731 (key 21)', '0x5eed748 (key 20)', '0x5eed75f (key 19)', '0x5eed781 (key 18)', '0x5eed81e (key 16)', '0x5eed89e (key 14)', '0x5eed8b5 (key 13)', '0x5eed99e (key 10)', '0x5eed9b5 (key 9)', '0x5eeda36 (key 7)', '0x5eeda4d (key 6)', '0x5eeda67 (key 5)', '0x5eeda81 (key 4)', '0x5eeda9b (key 3)'], 'fde': '0x5eebac0..0x5eebb14', 'note': 'std::map<int, double>::at: lower_bound(key) + equality check; returns &value (the double) and throws __throw_out_of_range("map::at") when the key is missing. 14 call sites, all inside the formatter (exhaustive census).'}, 'formatter': {'address': '0x5eed6f0', 'callers': ['0x5ef6b84 (per-level row, label "L" + decimal(level))', '0x5ef6e09 (Sum row, label "Sum")', '0x5ef70de (aggregate row, label "Int")', '0x5ef72dd (per-priority row, label from priority_name 0x5fcebc0)'], 'fde': '0x5eed6f0..0x5eedd9e', 'returns': "void (writes into the caller's buffer; rax is 0 on return)", 'signature': 'f(out=rdi: char*, label_ptr=rsi: std::string*, metrics=rdx: std::map<int, double>*; rcx ignored)'}, 'humansize': {'address': '0x61d0ba0', 'fde': '0x61d0ba0..0x61d0d96', 'note': 'formats a long (treated as an unsigned 64-bit value via the negative path) as "%.2f KB|MB|GB|TB": value = (double)u, multiply by 1/1024 until below 1024.0. 4 call sites in the binary: 1 here (0x5eedac6) and 3 in the stats-snapshot consumer 0x5eefda0 (0x5eefe27, 0x5eefe65, 0x5ef009c).'}, 'intfmt': {'address': '0x61d0940', 'fde': '0x61d0940..0x61d0b91', 'note': 'formats a long into a std::string as "%li" / "%liK" / "%liM" / "%liG" by |n| bands with truncating magic division into a 0x13-byte (19-byte) stack buffer via __snprintf_chk (0x61d09c9..0x61d09e1), so 20-byte INT64_MIN truncates to 18 bytes ("-92233720368547758"). 12 call sites: 2 here (0x5eed76c, 0x5eed796) and 10 in one other routine at 0x5ef5314..0x5ef5795 (not examined here).'}, 'label_assign': {'address': '0x5eebd00', 'fde': '0x5eebd00..0x5eebde3', 'note': 'std::string::assign(const char*): assigns a .rodata literal to a std::string. Re-shipped byte-identical from PR #3180\'s packet (string_assign.txt). Used by the big dump caller to set the label strings ("Level" 0x5ef6736, "Sum" 0x5ef6dfb, "Int" 0x5ef7064, "Priority" 0x5ef7114).'}, 'node_create': {'address': '0x5eed0a0', 'fde': '0x5eed0a0..0x5eed161', 'note': 'creates a fresh 0x58-byte outer-map node (operator new 0x58): key at +0x20, inner map header at +0x28 (color 0, parent 0, left 0, right = &header, count 0 -- an empty inner map), then _Rb_tree_insert_and_rebalance and the map count++. 4 call sites: 0x5ef1e9f, 0x5ef262e (unexamined routines), 0x5ef722b (Sum create), 0x5ef72ba (priority create).'}, 'outer_insert': {'address': '0x5ef1630', 'fde': '0x5ef1630..0x5ef1d33', 'note': "inserts metric ids 1..21 from one 192-byte level struct into an inner map<int, double> (see PR #3164). 4 call sites: 0x5ef1e2a, 0x5ef23b4, 0x5ef25bc, 0x5ef70d0 (the Int row's map)."}, 'priority_name': {'address': '0x5fcebc0', 'fde': '0x5fcebc0..0x5fcec41', 'note': 'assigns the priority name for a key into a std::string via 0x5fcd890: 0 Bottom, 1 Low, 2 High, 3 User, else Invalid. 2 call sites: 0x5ef72cd (site 4) and 0x61d5115 (unexamined).'}}, 'task': 'RE-001', 'unknowns': ["The 192-byte priority-aggregate struct at rsp+0x1f0 that outer_insert turns into the Int row's map is computed by the vectorized block at 0x5ef6e47..0x5ef7050 (including a ratio divsd at 0x5ef704c); its fields are not pinned here.", 'The sibling 0x5ef1d60 (FDE 0x5ef1d60..0x5ef1f39) that builds the priority outer map, and the filler 0x5ef1fa0 that rebuilds the level outer map, are not pinned beyond their call sites; whether the priority map always contains every key the site-4 loop asks for (which would make the node_create path dead code) is not established.', 'The Sum and priority create paths call node_create, which initializes an EMPTY inner map; a row printed from it would throw map::at on key 21, so those paths either never run in practice or abort the dump -- not resolved here.', "The second lower_bound walk in the site-4 loop (0x5ef725f..0x5ef729b) duplicates the first walk's key search; its exact role (insert-hint computation for the create path) is inferred, not proven.", "The int formatter's 10 other call sites (0x5ef5314..0x5ef5795) and priority_name's other caller (0x61d5115) belong to routines not examined here.", "The formatter's buffer is the caller's 2024-byte stack buffer; the formatter's own writes never pass offset 2000, but the caller's buffer size is inferred from the frame layout (0xca8 - 0x4c0), not from a stated allocation.", "What object *(owner+0x788) points to and what its +0x08 char* names (the header formatter's title argument) is not pinned in this packet; the row formatter does not use it."]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

def main():
    _exact_packet_check()
    data = BIN.read_bytes()
    loads = load_segments(data)

    # 1. artifact digest
    prov = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    want = next(f["sha256"] for f in prov["files"]
                if f["path"] == "artifacts/node/115/hl-node")
    check("artifact digest", sha256_file(BIN) == want, want[:12])

    # 2. manifest
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        manifest[name.strip()] = digest
    bad = [n for n, d in manifest.items()
           if sha256_file(PACKET / n) != d]
    extra = sorted(p.name for p in PACKET.iterdir()
                   if p.is_file() and p.name not in manifest
                   and p.name != "MANIFEST.sha256")
    check("manifest", not bad and not extra,
          "bad=%s extra=%s" % (bad, extra))

    # 3. excerpt regeneration
    regen_bad = []
    for name, (start, stop) in export_mod.EXCERPTS.items():
        out = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            cwd=str(ROOT), check=True, capture_output=True, text=True).stdout
        if (PACKET / name).read_text() != out:
            regen_bad.append(name)
    check("excerpt regeneration", not regen_bad, str(regen_bad))

    # 4. excerpt bytes vs raw binary
    n_lines = n_bad = 0
    for path in sorted(PACKET.glob("*.txt")):
        if path.name in ("frames.txt", "callers.tsv", "relocations.txt"):
            continue
        for line in path.read_text().splitlines():
            m = INSTR_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            n_lines += 1
            off = vaddr_to_offset(loads, addr, len(raw))
            if off is None or data[off:off + len(raw)] != raw:
                n_bad += 1
                if n_bad <= 5:
                    print("  byte mismatch %s:%#x" % (path.name, addr))
    check("excerpt bytes vs binary", n_bad == 0,
          "%d lines, %d bad" % (n_lines, n_bad))

    # 5. FDE lines
    frames_out = subprocess.run(
        ["readelf", "--debug-dump=frames-interp", str(BIN)],
        check=True, capture_output=True, text=True).stdout
    missing = [ln for ln in (PACKET / "frames.txt").read_text().splitlines()
               if ln.strip() and ln not in frames_out]
    check("FDE lines", not missing, str(missing))

    # 6. census reproduction
    cdata, exec_segs, cloads = census_mod.load_segments()
    calls = census_mod.scan_calls(cdata, exec_segs, census_mod.fde_ranges())
    stored = census_mod.scan_stored_qwords(cdata, cloads)
    rels = census_mod.scan_relative_relocations()
    tsv_lines = ["target\tkind\tsite"]
    for _name, target in census_mod.TARGETS.items():
        for kind in ("call", "jmp"):
            for site in calls[target][kind]:
                tsv_lines.append("0x%x\t%s\t0x%x" % (target, kind, site))
    rel_lines = []
    for _name, target in census_mod.TARGETS.items():
        rel_lines.append("0x%x relative_records:%s" % (
            target, (" " + " ".join("0x%x" % o for o in rels[target]))
            if rels[target] else " none"))
        rel_lines.append("0x%x stored_qwords:%s" % (
            target, (" " + " ".join(
                "0x%x%s" % (v, " (in .rela.dyn, addend field)" if r else "")
                for v, r in stored[target])) if stored[target] else " none"))
    tsv_ok = (PACKET / "callers.tsv").read_text().splitlines() == tsv_lines
    rel_ok = (PACKET / "relocations.txt").read_text().splitlines() == rel_lines
    check("census reproduction", tsv_ok and rel_ok,
          "tsv=%s rel=%s" % (tsv_ok, rel_ok))

    # 7. records + spot check
    records = json.loads((PACKET / "records.json").read_text())
    rebuilt = rebuild_spot_check(records)
    spot = records["model_spot_check"]
    spot_ok = rebuilt == spot["expected"]
    metrics = {int(k): v for k, v in spot["input"]["metrics"].items()}
    model_spot_ok = (model.format_row(spot["input"]["label"], metrics)
                     == spot["expected"])
    model_cols_ok = model.COLUMN_KEYS == records["columns"]["order"][1:]
    model_names_ok = (
        [(k, model.FIRST[k]) for k in sorted(model.FIRST)]
        == [(e["key"], e["name"])
            for e in records["columns"]["per_key"]])
    check("records + spot check",
          spot_ok and model_spot_ok and model_cols_ok and model_names_ok,
          "rebuild=%s model=%s cols=%s names=%s"
          % (spot_ok, model_spot_ok, model_cols_ok, model_names_ok))

    # 8. model tests
    proc = subprocess.run(
        [sys.executable, "tests/test_compaction_data_row_115.py"],
        cwd=str(ROOT), capture_output=True, text=True)
    check("model tests", proc.returncode == 0,
          proc.stdout.strip().splitlines()[-1] if proc.stdout
          else proc.stderr[-200:])

    # 9. literals: pinned .rodata strings and doubles match the binary.
    def read_vaddr(addr, size):
        off = vaddr_to_offset(loads, addr, size)
        assert off is not None, hex(addr)
        return data[off:off + size]

    lit_ok = True
    for addr, want_bytes in (
            (0x96C040, b"%4s %6d/%-3d %8s %5.1f %8.1f %7.1f %8.1f %9.1f "
                      b"%8.1f %9.1f %5.1f %8.1f %8.1f %9.2f %17.2f %9d "
                      b"%8.3f %7s %6s %9.1f %9.1f\n\x00"),
            (0x43338F, b"%li\x00"),
            (0x43C8B2, b"%liK\x00"),
            (0x44B579, b"%liM\x00"),
            (0x439651, b"%liG\x00"),
            (0x4311E3, b"%.2f %s\x00"),
            (0x43B717, b"KB\x00"),
            (0x43756A, b"MB\x00"),
            (0x436386, b"GB\x00"),
            (0x43A777, b"TB\x00"),
            (0x4408A7, b"map::at\x00"),
            (0x43E67D, b"L\x00"),
            (0x43F948, b"Sum\x00"),
            (0x441A38, b"Int\x00"),
            (0x44FD1A, b"Bottom\x00"),
            (0x43A5D9, b"Low\x00"),
            (0x4409FD, b"High\x00"),
            (0x4487BB, b"User\x00"),
            (0x432082, b"Invalid\x00")):
        if read_vaddr(addr, len(want_bytes)) != want_bytes:
            lit_ok = False
            print("  literal mismatch at %#x" % addr)
    for addr, want in ((0x459360, 2.0 ** 63),
                      (0x459168, 1.0 / 1024.0),
                      (0x4599E0, 1024.0)):
        got = struct.unpack_from("<d", data,
                                 vaddr_to_offset(loads, addr, 8))[0]
        if got != want:
            lit_ok = False
            print("  double mismatch at %#x: %r != %r" % (addr, got, want))
    check("literals", lit_ok)

    # 10. column order re-derived from main.txt
    order, detail = derive_vararg_order()
    check("column order", order == ["label"] + list(range(1, 22)),
          "%s order=%s" % (detail, order))

    print("ALL CHECKS PASSED" if not FAILURES
          else "FAILURES: %s" % ", ".join(FAILURES))
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
