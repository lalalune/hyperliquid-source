"""RE-001. #115 observer aggregation, sorted samples and saturating deadline."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-paths/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, liner, read = base["Build"], base["liner"], base["read"]
SITES = {
    0x1547541: '4885f60f8422110000',
    0x1547559: 'ff153194f9048b3c2439bb40020000',
    0x154756a: '0f57c00f11830002000048c7831002000000000000',
    0x1547586: '48c743580000000048c743500000000089bb40020000488b0424488983440200008b44240889834c020000',
    0x15475b1: '80bb5c02000001751cb9320000004c89f048f7e1f20f105c24100f803a1400004989c6eb06',
    0x15475fd: 'f20f59e366480f7ee149b8ffffffff',
    0x154770d: '488b8b000200004c01f148c7c2ffffffff4889ce480f42f2480f43f14889b300020000',
    0x1547730: '488b8b0802000048ffc1480f44ca48898b08020000',
    0x1547758: 'f20f118b100200004c8ba3f8010000',
    0x15477b7: '4889435048ffc148894b58f20f111cc24c39635876044c896358',
    0x1547852: '4c03737848c7c1ffffffff4c89f2480f42d1490f43d648895378',
    0x1547870: '488b938000000048ffc2480f44d148899380',
    0x1547898: 'f20f1183880000004c3bb3f8010000732b4c3b73607514',
    0x15478b5: 'ff15c587f904',
    0x15478c3: '488b4368f2420f111cf049ffc64c897370f20f108390000000f20f5fc3f20f118390000000',
    0x154792a: 'ff154096f904',
    0x1547988: 'ff15ea95f904',
    0x1547a01: 'ff159990f904',
    0x1547a48: '4c8d3581fff1fe488d0582fff1fe488d0d77fff1fe',
    0x1547a69: '4439290f92c2750a443920720de9f10b000084d20f84e90b0000',
    0x1547a87: '89bb280200004489ab2c0200004489a330020000',
    0x1547ac8: '48c743600000000048c7436808000000660f57c0660f114010660f110048c7402000000000',
    0x1547b81: 'f20f5ed8f20f115c2458',
    0x1547dea: 'b9320000004c89f848f7e10f8062',
    0x1547e27: 'ba5f0000004c89f848f7e20f80310c',
    0x1547ea0: 'ff151a91f904',
    0x1547f47: '4c8b63584983fc0a0f8202070000',
    0x1547fdd: 'f20f5eca66480f7ec8',
    0x154807c: 'e8ff8cffff',
    0x15480a8: 'b9320000004c89f848f7e10f80bc090000',
    0x15480e5: 'ba5a0000004c89f848f7e20f808b090000',
    0x1548118: 'ba5f0000004c89f848f7e2488974245048897c2448',
    0x1548260: 'f20f5ed066480f7ed1',
    0x15482b2: '4889ac24e00100004889b424e8010000',
    0x1548348: 'ff15728cf904',
    0x15483a3: 'f20f5954245866480f',
    0x154846a: '498d47ff4489f983e107',
    0x15484fd: 'f20f5e8424d0000000',
    0x154853d: 'f20f5cd0f20f59d2f20f58d1f20f5cd8f20f59dbf20f58da',
    0x1548610: 'f20f5ed8660f299c2420020000',
    0x1548657: '8b442408898358020000488b042448898350020000',
    0x15486d9: 'f2430f1044fef8f20f11442450440fb6bb5c0200004c3ba33802000076',
    0x1548704: 'f20f10055c0ef1feff150689f904',
    0x1548733: 'f20f51c8',
    0x1548873: '4488bc247c010000',
    0x1548a0b: '49c7c6ffffffffe9c5ebffff',
    0x1548a17: '4983ff15737c488d8c24d8000000ba010000004c89e74c89fee8bbe7f7ff',
    0x1548a3a: '4983ff157372488d8c2480010000ba010000004c89f74c89fee898e7f7ff',
    0x1548aa7: 'ff15db83f904',
    0x1548ac0: 'ff158a83f904',
    0x1548bd7: 'ff15b37df904',
    0x1548c53: 'ff15377df904',
    0x1548d56: '49c786f8010000d0070000',
    0x1548de2: '48b80000000000003e40498986200200',
    0x1548e0a: '41c6865c02000000',
    0x14c72a2: '4909f34c89d348f7d34d85d2490f49db4983c0f8',
    0x14f14ba: 'ff1538eefe04',
    0x14f234a: 'ff15e8dffe04',
    0x14d681f: 'e8ac0affff',
    0x14d68db: 'e8f0920700',
    0x14d9aef: 'e8dcd7feff',
    0x14d9bab: 'e820600700',
    0x14c7314: 'e8a7edffff',
    0x14c7329: 'e892edffff',
    0x4559c0: '00000000000000800000000000000080',
    0x459090: '000000000000f043',
    0x459568: '0000000000c08240',
    0x459ba0: '1656e79eaf03d23c',
    0x4679d0: 'ded6ff7f7f510100ffc99a3b',
}
SLOTS = {
    0x64e0990: 0x1629690, 0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0,
    0x64e0aa0: 0x16290d0, 0x64e0fc0: 0x162a290, 0x64e1018: 0x1570f30,
    0x64e0e88: 0x152dc10, 0x64e0e50: 0x152d270, 0x64e02f8: 0x14d67e0,
    0x64e0338: 0x14d9ab0, 0x64e0080: 0x14ca9a0,
}
GOT = {
    0x64e0f70: ("21duration_from_seconds", 0x15ed960),
    0x64e0f78: ("22overflowing_add_signed", 0x162a9a0),
    0x64e0aa0: ("8add_days", 0x16290d0),
    0x64df498: ("12handle_error", 0x141e264),
    0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64dfb58: ("22panic_on_ord_violation", 0x1686060),
}


def context(im):
    for site, raw in SITES.items():
        require(read(im, site, len(raw)//2) == bytes.fromhex(raw), f'site {site:#x}')
    require(all(im.relative()[k] == v for k, v in SLOTS.items()), "observer slots")
    require(im.exact_fde(0x1547530)[1] == 0x1547530 + 5747, "record extent")
    require(im.exact_fde(0x1548bb0)[1] == 0x1548bb0 + 909, "constructor extent")
    return {hex(a): raw for a, raw in SITES.items()}


def body(im, a):
    return read(im, a, im.exact_fde(a)[1] - a)


def indexes(directory):
    result = {}
    for path in sorted((directory / "16").glob("driver.*.rcgu.o")):
        if not path.name.startswith(("driver.driver.", "driver.stats.", "driver.node115_base-", "driver.chrono-")):
            continue
        b = Build(path.read_bytes())
        for (name, sec, v), (_, info, _, _, _, size) in zip(
                b.symbols, struct.iter_unpack("<IBBHQQ", b.data[".symtab"]), strict=True):
            if name and sec and info & 15 == 2 and sec.startswith(".text.") and v == 0 and size == len(b.data[sec]):
                require(name not in result, f"ambiguous function {name}")
                result[name] = (b, sec)
    return result


EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build c', '0x1570f30 observer deadline 271/286 raw', '0x1540d80 observer deque samples 679/691 raw', '0x152dc10 observer stable sort driver 245/277 raw', '0x154fbd0 observer median pivot 233/245 raw', '0x14c60c0 observer stable sort eight 841/853 raw', '0x152d270 observer stable sort driver 245/277 raw', 'Rejected 69 site changes, 6 opcodes and 29 redirects.', '4 new, 2 rechecked, 2629 bytes total.', 'Offline build d', '0x1570f30 observer deadline 271/286 raw', '0x1540d80 observer deque samples 679/691 raw', '0x152dc10 observer stable sort driver 245/277 raw', '0x154fbd0 observer median pivot 233/245 raw', '0x14c60c0 observer stable sort eight 841/853 raw', '0x152d270 observer stable sort driver 245/277 raw', 'Rejected 69 site changes, 6 opcodes and 29 redirects.', '4 new, 2 rechecked, 2629 bytes total.', '     Running tests/observer.rs (work/foundation-wave20-integrated/test-liner/debug/deps/observer-09160cc2c27498c4)', '', 'running 6 tests', 'test calendar_overflow_uses_max_and_the_interval_saturates_before_addition ... ok', 'test date_changes_clear_the_day_only_and_the_sample_deviation_uses_n_minus_one ... ok', 'test invalid_products_are_zero_but_raw_values_keep_their_total_order ... ok', 'test zero_bypasses_clock_and_the_boundary_sample_stays_in_the_window ... ok', 'test product_and_accumulated_sum_overflow_have_different_fallbacks ... ok', 'test first_two_thousand_in_window_latest_two_thousand_in_day ... ok', '', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    observed = context(im)
    index = indexes(directory)

    def one(marker, parent=None):
        if parent:
            b, sec = index[parent]
            pool = {name.removeprefix(".text.") for _, _, _, (name, _, _) in b.operands(sec)}
        else:
            pool = index
        name, = [n for n in pool if marker in n]
        require(name in index, f"missing definition {name}")
        return name

    record = one("ObserverStats6record")
    day = one("ObserverStats10day_report")
    deadline = one("observer8deadline", record)
    chosen = {
        0x1570f30: (deadline, "observer deadline", None),
        0x1540d80: (one("SpecFromIterNested", day), "observer deque samples", "rust-alloc"),
    }
    # Check both source instantiations at the two call sites. Shared target
    # routines receive only one row each even if both builds qualify.
    unmatched, edges = [], {}
    for caller, entry, drift, quick in [(record, 0x152dc10, 0x14f1380, 0x14d67e0),
                                         (day, 0x152d270, 0x14f2210, 0x14d9ab0)]:
        sort = one("driftsort_main", caller)
        sort_body = one("5drift4sort", sort)
        partition = one("9quicksort9quicksort", sort_body)
        small = one("small_sort_general", partition)
        pivot = one("median3_rec", partition)
        eight = one("sort8_stable", small)
        four = one("sort4_stable", eight)
        chosen[entry] = (sort, "observer stable sort driver", "rust-core")
        edges[drift] = sort_body
        for a, name, role in [(0x154fbd0, pivot, "observer median pivot"),
                              (0x14c60c0, eight, "observer stable sort eight")]:
            b, sec = index[name]
            if a in chosen:
                prev, prev_sec = index[chosen[a][0]]
                require(b.data[sec] == prev.data[prev_sec], "shared body")
                require(one("sort4_stable" if a == 0x14c60c0 else "median3_rec", name)
                        == (four if a == 0x14c60c0 else name), "shared call")
            else:
                chosen[a] = (name, role, "rust-core")
                if a == 0x14c60c0:
                    edges[0x14c5f40] = four
        for a, name in [(drift, sort_body), (quick, partition), (0x14c72d0, small),
                        (0x14c5f40, four), (0x14c71f0, one("insertion_sort_shift_left", caller))]:
            b, sec = index[name]
            raw, target = b.data[sec], body(im, a)
            fields = [dict(offset=p, kind=k, addend=d) for p, k, d, _ in b.operands(sec)]
            metrics = compare(raw, target, fields) if len(raw) == len(target) else None
            require(not metrics or not metrics["relocation_qualified"], "revisit sort")
            unmatched.append(dict(address=hex(a), name=name, size=len(raw), target_size=len(target),
                                  source_hex=raw.hex(), target_sha256=digest(target),
                                  relocations=fields, comparison=metrics))
    # Check the actual three destination bodies called by the time helper.
    supporting = []
    for slot in (0x64e0f70, 0x64e0f78, 0x64e0aa0):
        marker, a = GOT[slot]
        name = one(marker, deadline)
        b, sec = index[name]
        fields = [dict(offset=p, kind=k, addend=d) for p, k, d, _ in b.operands(sec)]
        raw, target = b.data[sec], body(im, a)
        metrics = compare(raw, target, fields)
        require(metrics["relocation_qualified"], f"deadline callee {a:#x}")
        supporting.append(dict(address=hex(a), name=name, relocations=fields, comparison=metrics,
                               target_sha256=digest(target), source_hex=raw.hex()))

    rows, code = {}, bytearray()
    for a, (name, method, dep) in chosen.items():
        b, sec = index[name]
        target, raw = body(im, a), b.data[sec]
        fields, links = [], []
        for p, k, d, (ref, s, v) in b.operands(sec):
            dest = a + p + 4 + struct.unpack_from("<i", target, p)[0]
            link = dict(offset=p, destination=dest, symbol=ref)
            require(d == -4, "addend")
            if k == 9:
                marker, resolved = GOT[dest]
                require(marker in ref and im.relative()[dest] == resolved, "GOT")
                link["resolved"] = resolved
            elif k == 4 and ref == "_Unwind_Resume":
                require(liner["bucket"]["plt_import"](im, dest) == ref, "unwind")
            elif k == 4:
                require(ref.removeprefix(".text.") == (chosen[dest][0] if dest in chosen else edges[dest]), "local call")
            else:
                require(k == 2 and dest == 0x4679d0 and v == 0 and
                        b.data[s] == read(im, dest, 12), "date maximum")
                link["symbol"] = "NaiveDateTime::MAX"
            links.append(link)
            fields.append(dict(offset=p, kind=k, addend=d))
        metrics = compare(raw, target, fields)
        require(metrics["relocation_qualified"], f"body {a:#x}")
        rows[a] = dict(start=a, end=a+len(raw), method=method, dependency=dep, symbol=name,
                       target_body_sha256=digest(target), source_body_sha256=digest(raw),
                       source_offset=len(code), comparison=metrics, relocations=fields, bindings=links)
        code.extend(raw)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{len(raw)} raw')
    controls(im, list(rows.values()), code)
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, context=observed, supporting=supporting, unmatched=unmatched), code


def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if field['kind'] == 22 else row['start'] + pos + 4 + disp
        require(dest == link['destination'], 'redirect')


def controls(im, records, source):
    im.blob = bytearray(im.blob)
    for address in SITES:
        p = im.offset(address)
        im.blob[p] ^= 1
        try:
            context(im)
        except ValueError as exc:
            require(str(exc) == f'site {address:#x}', 'wrong context failure')
        else:
            raise ValueError('accepted context change')
        finally:
            im.blob[p] ^= 1
    count = 0
    for row in records:
        a = row['start']
        code = source[row['source_offset']:][:row['end']-a]
        target = bytearray(read(im, a, len(code)))
        check_code(row, code, target)
        target[0] ^= 1
        require(not compare(code, target, row['relocations'])['relocation_qualified'], 'opcode')
        target[0] ^= 1
        for field in row['relocations']:
            pos = field['offset']
            target[pos] ^= 1
            require(compare(code, target, row['relocations'])['relocation_qualified'], 'displacement mask')
            try:
                check_code(row, code, target)
            except ValueError as exc:
                require(str(exc) == 'redirect', 'unexpected failure')
            else:
                raise ValueError('accepted redirect')
            target[pos] ^= 1
            count += 1
    print(f"Rejected {len(SITES)} site changes, {len(records)} opcodes and {count} redirects.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args.directory)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
