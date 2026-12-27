"""RE-001 #3906. Interpret authenticated #115 instructions with scripted imports."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
os.chdir(ROOT)
os.environ.update(CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR=str(ROOT / "work/f12target"))
spec = importlib.util.spec_from_file_location(
    "provider", P.parent / "RE-001-node115-entropy-provider-emulation/verify.py")
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
x = e.x
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def poll(rig):
    ptr = rig.regs[x.RDI]
    rig.pointers_seen.append(ptr)
    e.Rig.hook_poll(rig)
    if len(rig.pointers_seen) == 1:
        rig.memory.write(ptr + 6, 2, 0x8000)
    elif len(rig.pointers_seen) == 2:
        rig.memory.write(ptr, 4, 0xfffffffd)
        rig.memory.write(ptr + 4, 2, 9)
        rig.memory.write(ptr + 6, 2, 65535)


def trace(image, terminal, patches=None):
    rig = e.Rig(image, patches)
    rig.pointers_seen = []
    rig.slots[rig.pointers[0x64e2320]] = poll
    script = {"open": [7] if terminal < 0 else [7, 19],
              "poll": [[-1, 4], [-1, 11], [-1, 12] if terminal < 0 else terminal]}
    row = e.run_case(rig, dict(name="retry", has=0, fd=e.UNINIT, len=0, race=None, script=script))
    print("patched" if patches else "ELF", terminal, row[5], row[7], row[9])
    e.need(not row[5].startswith("halt:"), row[5])
    records = re.findall(r"poll\(\{fd=(-?\d+),events=(\d+),revents=(\d+)\},1,-1\)", row[9])
    closed = re.findall(r"close\((-?\d+)\)", row[9])
    e.need(len(records) == 3 and len(closed) == 1, "poll/close count")
    if not patches:
        e.need(len(set(rig.pointers_seen)) == 1, "record moved")
        e.need({0x1771af8, 0x1771b97, 0x1771bad, 0x1771bb2,
                0x1771bc1 if terminal < 0 else 0x1771b06} <= rig.seen, "CFG")
    inputs = "/".join(",".join(r) for r in records)
    return f"TRACE {terminal} {inputs} {closed[0]} {int(row[5], 0)} {rig.memory.statics[e.FD]}"


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Python 3.12.3 Capstone 5.0.7', "['0x17718f0', '0x1771bdc'] 748 202 c39ac07fd19059df50259545dcd8a007489d59283eab2dc1024a04032c34896f", "['0x5bb9850', '0x5bb99ad'] 0x64e22f8 RELATIVE 0x17718f0 0x64e2320 R_X86_64_GLOB_DAT poll", '0x5bb987c ff15768a9200 call qword ptr [rip + 0x928a76]', '0x1771ad9 8944240c mov dword ptr [rsp + 0xc], eax', '0x1771add 89442410 mov dword ptr [rsp + 0x10], eax', '0x1771ae1 c744241401000000 mov dword ptr [rsp + 0x14], 1', '0x1771ae9 488d7c2410 lea rdi, [rsp + 0x10]', '0x1771aee be01000000 mov esi, 1', '0x1771af3 baffffffff mov edx, 0xffffffff', '0x1771af8 ff152208d704 call qword ptr [rip + 0x4d70822]', '0x1771afe 85c0 test eax, eax', '0x1771b00 787a js 0x1771b7c', '0x1771b02 8b7c240c mov edi, dword ptr [rsp + 0xc]', '0x1771b06 ff156ce3d604 call qword ptr [rip + 0x4d6e36c]', '0x1771b7c 4c8d7c2410 lea r15, [rsp + 0x10]', '0x1771b81 4c8b259807d704 mov r12, qword ptr [rip + 0x4d70798]', '0x1771b88 eb18 jmp 0x1771ba2', '0x1771b8a be01000000 mov esi, 1', '0x1771b8f 4c89ff mov rdi, r15', '0x1771b92 baffffffff mov edx, 0xffffffff', '0x1771b97 41ffd4 call r12', '0x1771b9a 85c0 test eax, eax', '0x1771b9c 0f8960ffffff jns 0x1771b02', '0x1771ba2 ffd5 call rbp', '0x1771ba4 8b00 mov eax, dword ptr [rax]', '0x1771ba6 85c0 test eax, eax', '0x1771ba8 7e0c jle 0x1771bb6', '0x1771baa 83f80b cmp eax, 0xb', '0x1771bad 74db je 0x1771b8a', '0x1771baf 83f804 cmp eax, 4', '0x1771bb2 74d6 je 0x1771b8a', '0x1771bb4 eb05 jmp 0x1771bbb', '0x1771bb6 b801000080 mov eax, 0x80000001', '0x1771bbb 8b7c240c mov edi, dword ptr [rsp + 0xc]', '0x1771bbf 89c3 mov ebx, eax', '0x1771bc1 ff15b1e2d604 call qword ptr [rip + 0x4d6e2b1]', 'ELF 0 0x0 19 lock open(/dev/random,0x80000,al=0)=7 poll({fd=7,events=1,revents=0},1,-1)=-1 errno=4 poll({fd=7,events=1,revents=32768},1,-1)=-1 errno=11 poll({fd=-3,events=9,revents=65535},1,-1)=0 close(7) open(/dev/urandom,0x80000,al=0)=19 FD:=19 unlock', 'ELF 1 0x0 19 lock open(/dev/random,0x80000,al=0)=7 poll({fd=7,events=1,revents=0},1,-1)=-1 errno=4 poll({fd=7,events=1,revents=32768},1,-1)=-1 errno=11 poll({fd=-3,events=9,revents=65535},1,-1)=1 close(7) open(/dev/urandom,0x80000,al=0)=19 FD:=19 unlock', 'ELF -1 0xc UNINIT lock open(/dev/random,0x80000,al=0)=7 poll({fd=7,events=1,revents=0},1,-1)=-1 errno=4 poll({fd=7,events=1,revents=32768},1,-1)=-1 errno=11 poll({fd=-3,events=9,revents=65535},1,-1)=-1 errno=12 close(7) unlock', 'patched 0 0x0 19 lock open(/dev/random,0x80000,al=0)=7 poll({fd=7,events=1,revents=0},1,-1)=-1 errno=4 poll({fd=7,events=7,revents=0},1,-1)=-1 errno=11 poll({fd=-3,events=9,revents=65535},1,-1)=0 close(-3) open(/dev/urandom,0x80000,al=0)=19 FD:=19 unlock', 'rejected 0x1771b80 10->0c TRACE 0 7,1,0/7,7,0/-3,9,65535 -3 0 19', 'rustc 1.95.0 (59807616e 2026-04-14)', 'cargo +1.95.0 test --offline --locked --manifest-path src/node115-entropy-provider/Cargo.toml -- --nocapture --test-threads=1', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test provider_deviations_fail_reseed_rows ... ok', 'test provider_outcomes_reproduce_reseed_rows ... ok', 'test sampled_provider_statuses_stay_in_range ... ok', 'test status_premises_outside_the_provider_range_have_no_script ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test adapter_outcome_follows_target_status ... ok', 'test corrupted_target_fields_are_detected ... ok', 'test target_rows_replay_exactly ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'cargo +1.95.0 run --offline --locked --manifest-path src/node115-entropy-provider/Cargo.toml --example poll_record', 'TRACE 0 7,1,0/7,1,32768/-3,9,65535 7 0 19', 'TRACE 1 7,1,0/7,1,32768/-3,9,65535 7 0 19', 'TRACE -1 7,1,0/7,1,32768/-3,9,65535 7 12 18446744073709551615', 'SCALAR 0 7,1,0/7,1,0/7,1,0 7 0 19', 'cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-entropy-provider/Cargo.toml -- --nocapture --test-threads=1', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test provider_deviations_fail_reseed_rows ... ok', 'test provider_outcomes_reproduce_reseed_rows ... ok', 'test sampled_provider_statuses_stay_in_range ... ok', 'test status_premises_outside_the_provider_range_have_no_script ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test adapter_outcome_follows_target_status ... ok', 'test corrupted_target_fields_are_detected ... ok', 'test target_rows_replay_exactly ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'cargo +1.95.0 run --offline --locked --release --manifest-path src/node115-entropy-provider/Cargo.toml --example poll_record', 'TRACE 0 7,1,0/7,1,32768/-3,9,65535 7 0 19', 'TRACE 1 7,1,0/7,1,32768/-3,9,65535 7 0 19', 'TRACE -1 7,1,0/7,1,32768/-3,9,65535 7 12 18446744073709551615', 'SCALAR 0 7,1,0/7,1,0/7,1,0 7 0 19', 'PASS three traces per profile and one rejected pointer mutation']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    image = x.load_image(expected=digest)
    insns, facts = e.static_facts(image)
    print("RE-001 #3906 Linux x86-64 #115", digest, "Python", sys.version.split()[0],
          "Capstone", e.CAPSTONE)
    print(facts["fde"], facts["bytes"], facts["instructions"], facts["body_sha256"])
    caller = image.exact_fde(0x5bb9850)
    e.need(caller == (0x5bb9850, 0x5bb99ad), "caller FDE")
    site = 0x5bb987c
    at = image.offset(site)
    call = next(e.Cs(e.CS_ARCH_X86, e.CS_MODE_64).disasm(image.blob[at:at+6], site))
    slot = site + 6 + int.from_bytes(call.bytes[2:], "little", signed=True)
    e.need(call.bytes[:2] == b"\xff\x15" and slot == 0x64e22f8
           and image.relative()[slot] == e.ENTRY, "caller relocation")
    print([hex(v) for v in caller], hex(slot), "RELATIVE", hex(e.ENTRY),
          "0x64e2320", facts["slots"]["0x64e2320"])
    for i in [call, *insns]:
        if (i.address == site or 0x1771ad9 <= i.address <= 0x1771b06
                or 0x1771b7c <= i.address <= 0x1771bc1):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    target = [trace(image, t) for t in (0, 1, -1)]
    va = 0x1771b80
    e.need(image.blob[image.offset(va)] == 16, "retry LEA displacement")
    corrupt = trace(image, 0, {va: 12})
    e.need(corrupt != target[0], "missed corrupted retry pointer")
    e.need(corrupt == "TRACE 0 7,1,0/7,7,0/-3,9,65535 -3 0 19", "mutation signature")
    print("rejected 0x1771b80 10->0c", corrupt)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for profile in ([], ["--release"]):
        cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", *profile,
               "--manifest-path", "src/node115-entropy-provider/Cargo.toml",
               "--", "--nocapture", "--test-threads=1"]
        print(*cmd)
        out = subprocess.check_output(cmd, text=True)
        for line in out.splitlines():
            if "test result:" in line or line.endswith(" ... ok"):
                print(line)
        cmd = ["cargo", "+1.95.0", "run", "--offline", "--locked", *profile,
               "--manifest-path", "src/node115-entropy-provider/Cargo.toml",
               "--example", "poll_record"]
        print(*cmd)
        replay = subprocess.check_output(cmd, text=True)
        print(replay, end="")
        e.need(re.findall("TRACE .*", replay) == target, "Rust/ELF mismatch")
        scalar = re.findall("SCALAR .*", replay)
        e.need(scalar == ["SCALAR 0 7,1,0/7,1,0/7,1,0 7 0 19"]
               and scalar[0][7:] != target[0][6:], "scalar control")
    print("PASS three traces per profile and one rejected pointer mutation")


if __name__ == "__main__":
    main()
