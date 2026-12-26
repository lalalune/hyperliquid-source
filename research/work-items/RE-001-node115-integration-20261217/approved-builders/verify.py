"""#3921 approvedBuilders, static Linux node #115. No captured execution."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import sys

EXPECTED_PROBE_RS_EXACT = ['// Append in a temporary integration test after an unchanged http_server.rs.', 'use hl_node::engine;', '', '#[test]', 'fn approved_builders_probe() {', '    use info_api::handler::InfoApiServer;', '    let out = std::path::PathBuf::from(std::env::var_os("INFO_QUERY_OUT").unwrap());', '    let dir = out.join("approval-synthetic");', '    std::fs::create_dir(&dir).unwrap();', '    let cases = std::fs::read_to_string(out.join("cases.tsv")).unwrap();', '    let mut data = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();', '    let mut requests = Vec::new();', '    let mut single = None;', '    let mut full = None;', '    let mut entries = 0;', '    for line in cases.lines() {', "        let mut row = line.split('\\t');", '        let owner = engine::parse_hex_20(row.next().unwrap()).unwrap();', '        let keys: Vec<_> = row', '            .next()', '            .unwrap()', "            .split(',')", '            .filter(|&k| k != "-")', '            .map(|k| engine::parse_hex_20(k).unwrap())', '            .collect();', '        let expected = row.next().unwrap();', '        assert_eq!(row.next(), None);', '        for (n, key) in keys.iter().rev().enumerate() {', '            let fee = (n + 1) as f64 / 100_000.0;', '            data.approve_builder_fee(owner, *key, fee).unwrap();', '            entries += 1;', '        }', '        if keys.len() == 1 && single.is_none() {', '            single = Some((owner, keys[0], expected));', '        }', '        if keys.len() == 10 {', '            full = Some((owner, keys[0], expected));', '        }', '        requests.push((owner, expected));', '    }', '    assert_eq!((requests.len(), entries), (21, 100));', '    let eng = Arc::new(RwLock::new(data));', '    let local = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);', '    let model = || InfoApiServer::new(eng.read().unwrap().info_state_snapshot(0));', '    let mut live = model();', '    let mut discrepancies = [0; 4];', '    let mut actual = String::new();', '    let mut check = |server: &mut InfoApiServer, user: [u8; 20], wanted: &str| {', '        let wire = format_hex_20(&user);', '        let req = format!(r#"{{"type":"approvedBuilders","user":"{wire}"}}"#);', '        let (status, _, integrated) = handle_info_request(req.as_bytes(), local, &eng);', '        let isolated = server.handle_post(local, req.as_bytes(), 0.0);', '        discrepancies[0] += usize::from(status != 200 || integrated != wanted);', '        discrepancies[1] += usize::from(isolated.status != 200 || isolated.body != wanted);', '        actual.push_str(&format!(', '            "{wire}\\t{status}\\t{integrated}\\t{}\\t{}\\n",', '            isolated.status, isolated.body', '        ));', '        assert_eq!(server.active_snapshot_readers(), 0);', '    };', '    for &(owner, expected) in &requests {', '        check(&mut live, owner, expected);', '    }', '    let (owner, key, expected) = single.unwrap();', '    eng.write()', '        .unwrap()', '        .approve_builder_fee(owner, key, 0.0)', '        .unwrap();', '    assert!(', '        eng.read()', '            .unwrap()', '            .approved_builders_for_user(&owner)', '            .is_empty()', '    );', '    check(&mut model(), owner, "[]");', '    eng.write()', '        .unwrap()', '        .approve_builder_fee(owner, key, 0.00042)', '        .unwrap();', '    check(&mut model(), owner, expected);', '    let (owner, key, expected) = full.unwrap();', '    assert!(', '        eng.write()', '            .unwrap()', '            .approve_builder_fee(owner, [0x55; 20], 0.00001)', '            .is_err()', '    );', '    eng.write()', '        .unwrap()', '        .approve_builder_fee(owner, key, 0.00032)', '        .unwrap();', '    check(&mut model(), owner, expected);', '    for bad in [', '        r#"{"type":"approvedBuilders"}"#,', '        r#"{"type":"approvedBuilders","user":"0x00"}"#,', '        r#"{"type":"approvedBuilders","user":"0x111111111111111111111111111111111111111G"}"#,', '        r#"{"type":"approvedBuilders","nested":{"user":"0x1111111111111111111111111111111111111111"}}"#,', '        r#"{"type":"approvedBuilders","user":null}"#,', '    ] {', '        let (status, _, body) = handle_info_request(bad.as_bytes(), local, &eng);', '        let isolated = live.handle_post(local, bad.as_bytes(), 0.0);', '        discrepancies[2] += usize::from(status != 422);', '        discrepancies[3] += usize::from(isolated.status != 422);', '        actual.push_str(&format!(', '            "invalid\\t{status}\\t{body}\\t{}\\t{}\\n",', '            isolated.status, isolated.body', '        ));', '        assert_eq!(live.active_snapshot_readers(), 0);', '    }', '    std::fs::write(out.join("approvals.tsv"), actual).unwrap();', '    println!(', '        "owners=21 entries=100 valid=24 invalid=5 mismatches [valid integrated, model, invalid integrated, model]={discrepancies:?}"', '    );', '    assert_eq!(discrepancies, [0; 4]);', '}']

def probe_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_PROBE_RS_EXACT else 'probe.rs'

EXPECTED_TRACE_TXT_EXACT = ['node115 sha256=a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone=5.0.7', 'replayed info-query-links bb87e509755cd17b8b78cc61573acb01ad159f29c2c7aa0b685314ea24cc2c42', '50\tapprovedBuilders\t0x2975885\tboxed\t0x297441f\t0x6443250\t51\t0x297440c\t-\t-\t-\t0x297fd00\t0x297fd82\t0x6442840\t0x297fd9e\t0x297a3f0\t0x297a458\t0x29c4ef0\tqualified\t0x29c4f6a\t0x29c570e\t0x2a4e390\t0x2a4e42c\t0x2975425\t52\t0\t0x2f00c98\t0x2f00ca7\t0x2ef6f80', 'FDE 0x273bf30..0x273ebc0 533860cfc14dc8fe1bc4ff61982132061fc24246cf045ffd5504b505b60f481d', '273c0e7 488d0d32a6d1fd lea rcx, [rip - 0x22e59ce] va=0x456720', '273c0f6 41b810000000 mov r8d, 0x10', '273c0fc e8af01fbff call 0x26ec2b0', '273c10a 4983c608 add r14, 8', '273c10e 488d358fded1fd lea rsi, [rip - 0x22e2171] va=0x459fa4', '273c118 ba04000000 mov edx, 4', '273c120 e83bf9faff call 0x26eba60', 'FDE 0x29738e0..0x2977559 32b39d0c78b33e1a45c828cf3d8f8eda7a6ac8d17972f8bdbda0da6f6807b505', '2975888 8b4318 mov eax, dword ptr [rbx + 0x18]', '2975892 f30f6f4308 movdqu xmm0, xmmword ptr [rbx + 8]', '29758a5 488d742470 lea rsi, [rsp + 0x70]', '29758aa e8d16f0000 call 0x297c880', 'FDE 0x2a4e390..0x2a4ea1b 11d5c23880a6705f7975eb1d86d7af22844538726615ad71f4441281550d29cf', '2a4e3a7 8b4620 mov eax, dword ptr [rsi + 0x20]', '2a4e3b1 0f104610 movups xmm0, xmmword ptr [rsi + 0x10]', '2a4e4c4 be48130000 mov esi, 0x1348', '2a4e4c9 4903b6000b0000 add rsi, qword ptr [r14 + 0xb00]', '2a4e4d5 488d542440 lea rdx, [rsp + 0x40]', '2a4e4da ff15b08ba903 call qword ptr [rip + 0x3a98bb0] va=0x64e7090 ->0x2ef4050', '2a4e66a be48130000 mov esi, 0x1348', '2a4e66f 4903b6000b0000 add rsi, qword ptr [r14 + 0xb00]', '2a4e67b 488d542410 lea rdx, [rsp + 0x10]', '2a4e680 ff150a8aa903 call qword ptr [rip + 0x3a98a0a] va=0x64e7090 ->0x2ef4050', 'FDE 0x2ef4050..0x2ef4186 29e3c5cafcc457dd9c4afea2c4d7bd5b19880ef116be432c52ac5d530fd31dd7', '2ef4058 488dbeb0000000 lea rdi, [rsi + 0xb0]', '2ef405f 4889d6 mov rsi, rdx', '2ef4062 e8a96dffff call 0x2eeae10', '2ef406a 743c je 0x2ef40a8', '2ef406c 488b8880000000 mov rcx, qword ptr [rax + 0x80]', '2ef4076 48f7da neg rdx', '2ef4079 714c jno 0x2ef40c7', '2ef407b 488b8888000000 mov rcx, qword ptr [rax + 0x88]', '2ef4090 488bb898000000 mov rdi, qword ptr [rax + 0x98]', '2ef4097 488b8090000000 mov rax, qword ptr [rax + 0x90]', '2ef40a8 48c7042400000000 mov qword ptr [rsp], 0', '2ef40b0 48c744240801000000 mov qword ptr [rsp + 8], 1', '2ef40b9 48c744241000000000 mov qword ptr [rsp + 0x10], 0', '2ef40c7 488bb898000000 mov rdi, qword ptr [rax + 0x98]', '2ef40d3 488bb090000000 mov rsi, qword ptr [rax + 0x90]', '2ef40e9 4929f0 sub r8, rsi', '2ef40ef 4c29c2 sub rdx, r8', '2ef40f2 7710 ja 0x2ef4104', '2ef4104 488b8088000000 mov rax, qword ptr [rax + 0x88]', '2ef410b 48c1e605 shl rsi, 5', '2ef4112 48c1e105 shl rcx, 5', '2ef4119 48c1e205 shl rdx, 5', '2ef4120 41b802000000 mov r8d, 2', '2ef415f e88c13ffff call 0x2ee54f0', '2ef4169 48894310 mov qword ptr [rbx + 0x10], rax', 'FDE 0x2eeae10..0x2eeb13a d4b048c67fd138b9244d3299cb2f655db4989ad9b89eb0cf2373c78396407a36', '2eeae1e 7446 je 0x2eeae66', '2eeae2e f30f6f8ae8000000 movdqu xmm1, xmmword ptr [rdx + 0xe8]', '2eeae3f 660f6e92f8000000 movd xmm2, dword ptr [rdx + 0xf8]', '2eeae55 81f9ffff0000 cmp ecx, 0xffff', '2eeb074 48c1e308 shl rbx, 8', '2eeb07c f30f6fa41ae8000000 movdqu xmm4, xmmword ptr [rdx + rbx + 0xe8]', '2eeb08e 660f6eac1af8000000 movd xmm5, dword ptr [rdx + rbx + 0xf8]', '2eeb0a6 4181feffff0000 cmp r14d, 0xffff', 'FDE 0x2ee54f0..0x2ee5820 afef23181a3f64e8b97d36758540176e91e6bd3571860645b4661126eb5a0bc5', '2ee5507 833e02 cmp dword ptr [rsi], 2', '2ee551d 410f104718 movups xmm0, xmmword ptr [r15 + 0x18]', '2ee553b 488d5020 lea rdx, [rax + 0x20]', '2ee554f e81c260200 call 0x2f07b70', '2ee555d 8b4810 mov ecx, dword ptr [rax + 0x10]', '2ee5564 0f1000 movups xmm0, xmmword ptr [rax]', '2ee569f 4883c314 add rbx, 0x14', '2ee56a3 48837c242002 cmp qword ptr [rsp + 0x20], 2', '2ee56bf 0f104210 movups xmm0, xmmword ptr [rdx + 0x10]', '2ee56e0 488d4820 lea rcx, [rax + 0x20]', '2ee5703 e868240200 call 0x2f07b70', '2ee5711 8b4810 mov ecx, dword ptr [rax + 0x10]', '2ee571b 0f1000 movups xmm0, xmmword ptr [rax]', 'FDE 0x2f07b70..0x2f07d64 735fe4c330ca4686158d1be1e0d6ccb269f1acccddb8f8371a1793cefb20ae5e', '2f07bc0 488b8040010000 mov rax, qword ptr [rax + 0x140]', '2f07c37 0fb7883e010000 movzx ecx, word ptr [rax + 0x13e]', '2f07c5f 0fb7903c010000 movzx edx, word ptr [rax + 0x13c]', '2f07c7b 480548010000 add rax, 0x148', '2f07d11 488d0492 lea rax, [rdx + rdx*4]', '2f07d15 488d0481 lea rax, [rcx + rax*4]', '2f07d19 4883c060 add rax, 0x60', 'FDE 0x2a43d70..0x2a44603 5f63744570b10b0c710f702389da3275a0e7a951ca3d69f1efd2671e86d97c57', '2a43f89 ba14000000 mov edx, 0x14', '2a43f97 ff15b3bba903 call qword ptr [rip + 0x3a9bbb3] va=0x64dfb50', '2a441f7 4883ef80 sub rdi, -0x80', '2a44201 e8da23a8ff call 0x24c65e0', '2a44264 e87723a8ff call 0x24c65e0', 'FDE 0x24c65e0..0x24c67ab c7e82572fac8b8b19011d8fab1128cfee8b90ccd28b2119fcc66e2b571952504', '24c6691 488b2db8940104 mov rbp, qword ptr [rip + 0x40194b8] va=0x64dfb50', '24c66b6 ba14000000 mov edx, 0x14', '24c66bf ffd5 call rbp', '24c66c7 4d0f4fec cmovg r13, r12', '24c6746 ba14000000 mov edx, 0x14', '24c674f ff15fb930104 call qword ptr [rip + 0x40193fb] va=0x64dfb50', '24c675b 4c0f4ffb cmovg r15, rbx', 'FDE 0x2ef6f80..0x2ef732b 290ed476e8dbcb5e9c5b44f5e8761fbd2a9b6f26f4b8f000bcd84be82cc98f3c', '2ef6fd1 e8baadfbff call 0x2eb1d90', '2ef7268 6641c78688000000c800 mov word ptr [r14 + 0x88], 0xc8', 'FDE 0x2eb1d90..0x2eb1efd b637d30d402dd5d9dca71790874e60a4796a4170117040741e7734c32b554f36', '2eb1da0 4c8b7608 mov r14, qword ptr [rsi + 8]', '2eb1da4 4c8b6610 mov r12, qword ptr [rsi + 0x10]', '2eb1dbc c604305b mov byte ptr [rax + rsi], 0x5b', '2eb1dca 0f84ca000000 je 0x2eb1e9a', '2eb1de4 be2a000000 mov esi, 0x2a', '2eb1de9 b914000000 mov ecx, 0x14', '2eb1df4 e8b7c30200 call 0x2ede1b0', '2eb1e0a 4983c614 add r14, 0x14', '2eb1e35 c604302c mov byte ptr [rax + rsi], 0x2c', '2eb1e56 b914000000 mov ecx, 0x14', '2eb1e64 e847c30200 call 0x2ede1b0', '2eb1e69 4983c614 add r14, 0x14', '2eb1ea3 c604305d mov byte ptr [rax + rsi], 0x5d', 'FDE 0x2ede1b0..0x2ede2b4 be12a998a3d3b51be321ffb960a58103ef2e2c3bbfeca1f80ae432bb5df59e12', '2ede1bd 4531c0 xor r8d, r8d', '2ede1c0 ff15426b6003 call qword ptr [rip + 0x3606b42] va=0x64e4d08 ->0x2eabb50', '2ede1da c6043122 mov byte ptr [rcx + rsi], 0x22', '2ede1eb e8e0c9feff call 0x2ecabd0', '2ede1fd c6043022 mov byte ptr [rax + rsi], 0x22', 'FDE 0x2eabb50..0x2eabcde a4ade37e9aec972480063da782bee7d212fa6a8aeac7a864ef3c36e1439fadf7', '2eabb62 66c7073078 mov word ptr [rdi], 0x7830', '2eabb77 41c1ea04 shr r10d, 4', '2eabb84 4584d8 test r8b, r11b', '2eabb89 488d05b0a15afd lea rax, [rip - 0x2a55e50] va=0x455d40', '2eabba6 4183e10f and r9d, 0xf', '2eabbaa 4c8d158fa15afd lea r10, [rip - 0x2a55e71] va=0x455d40', 'comparison symbol 0x64dfb50 memcmp', 'owners=21 keys=100 ring_views=1449 leaf_views=63 fills=3 expected_sha256=0f58b804384c07c7b9c7c93f315c8eb525fba9c686312f86ec5806ba878b1146']

def trace_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TRACE_TXT_EXACT else 'trace.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if probe_rs_exact_mismatch(open(_exact_dir / 'probe.rs').read().splitlines()):
    raise AssertionError('probe.rs exact mismatch')
if trace_txt_exact_mismatch(open(_exact_dir / 'trace.txt').read().splitlines()):
    raise AssertionError('trace.txt exact mismatch')



def log(*args):
    print(*args, file=sys.stderr)


# Recheck the complete 55-variant map before extending this specific reader.
root = Path("research/work-items/RE-001-node115-integration-20261217/info-query-links")
routes, checked = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(routes), contextlib.redirect_stderr(checked):
    q = runpy.run_path(str(root / "verify.py"))
assert routes.getvalue() == (root / "routes.tsv").read_text()
assert checked.getvalue() == (root / "verified.txt").read_text()
route, = [r for r in q["rows"] if r[1] == "approvedBuilders"]
assert (int(route[0]), route[2], route[21], int(route[24]), route[28]) == (
    50, 0x2975885, 0x2a4e390, 52, 0x2ef6f80)
log(next(line for line in checked.getvalue().splitlines() if line.startswith("node115 sha256=")))
log("replayed info-query-links", q["sha"](routes.getvalue().encode()))
log(next(line for line in routes.getvalue().splitlines() if "\tapprovedBuilders\t" in line))

# Each line lists an indexed FDE followed by selected instruction starts.
sites = """273bf30 273c0e7 273c0f6 273c0fc 273c10a 273c10e 273c118 273c120
29738e0 2975888 2975892 29758a5 29758aa
2a4e390 2a4e3a7 2a4e3b1 2a4e4c4 2a4e4c9 2a4e4d5 2a4e4da 2a4e66a 2a4e66f 2a4e67b 2a4e680
2ef4050 2ef4058 2ef405f 2ef4062 2ef406a 2ef406c 2ef4076 2ef4079 2ef407b 2ef4090 2ef4097 2ef40a8 2ef40b0 2ef40b9 2ef40c7 2ef40d3 2ef40e9 2ef40ef 2ef40f2 2ef4104 2ef410b 2ef4112 2ef4119 2ef4120 2ef415f 2ef4169
2eeae10 2eeae1e 2eeae2e 2eeae3f 2eeae55 2eeb074 2eeb07c 2eeb08e 2eeb0a6
2ee54f0 2ee5507 2ee551d 2ee553b 2ee554f 2ee555d 2ee5564 2ee569f 2ee56a3 2ee56bf 2ee56e0 2ee5703 2ee5711 2ee571b
2f07b70 2f07bc0 2f07c37 2f07c5f 2f07c7b 2f07d11 2f07d15 2f07d19
2a43d70 2a43f89 2a43f97 2a441f7 2a44201 2a44264
24c65e0 24c6691 24c66b6 24c66bf 24c66c7 24c6746 24c674f 24c675b
2ef6f80 2ef6fd1 2ef7268
2eb1d90 2eb1da0 2eb1da4 2eb1dbc 2eb1dca 2eb1de4 2eb1de9 2eb1df4 2eb1e0a 2eb1e35 2eb1e56 2eb1e64 2eb1e69 2eb1ea3
2ede1b0 2ede1bd 2ede1c0 2ede1da 2ede1eb 2ede1fd
2eabb50 2eabb62 2eabb77 2eabb84 2eabb89 2eabba6 2eabbaa"""
ins = {}
rip, read, rel = q["rip"], q["read"], q["rel"]
for line in sites.splitlines():
    frame, *pcs = [int(x, 16) for x in line.split()]
    by_pc = q["lookup"](frame)
    end, digest = q["frames"][frame]
    log(f"FDE 0x{frame:x}..0x{end:x} {digest}")
    for pc in pcs:
        i = ins[pc] = by_pc[pc]
        ref = rip(i)
        target = f" va={ref:#x}" if ref is not None else ""
        if ref in rel:
            target += f" ->{rel[ref]:#x}"
        log(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{target}")


def imm(pc):
    op = ins[pc].operands[-1]
    assert op.type == q["X86_OP_IMM"]
    return op.imm


def disp(pc):
    op = ins[pc].operands[-1]
    assert op.type == q["X86_OP_MEM"]
    return op.mem.disp


def literal(pc, length):
    return read(".rodata", rip(ins[pc]), length)


assert literal(0x273c0e7, imm(0x273c0f6)) == b"approvedBuilders"
assert literal(0x273c10e, imm(0x273c118)) == b"user"
for pc, dest in ((0x2a4e4da, 0x2ef4050), (0x2a4e680, 0x2ef4050), (0x2ede1c0, 0x2eabb50)):
    assert ins[pc].mnemonic == "call" and rel[rip(ins[pc])] == dest
for pc, dest in ((0x2ef4062, 0x2eeae10), (0x2ef415f, 0x2ee54f0),
                 (0x2ee554f, 0x2f07b70), (0x2ee5703, 0x2f07b70),
                 (0x2a44201, 0x24c65e0), (0x2a44264, 0x24c65e0),
                 (0x2ef6fd1, 0x2eb1d90), (0x2eb1df4, 0x2ede1b0), (0x2eb1e64, 0x2ede1b0)):
    assert q["direct"](ins[pc]) == dest
assert imm(0x2ef406a) == 0x2ef40a8
assert [imm(a) for a in (0x2ef40a8, 0x2ef40b0, 0x2ef40b9)] == [0, 1, 0]
assert disp(0x2eeae2e) == disp(0x2eeb07c) == 0xe8
assert disp(0x2eeae3f) == disp(0x2eeb08e) == 0xf8
assert imm(0x2eeae55) == imm(0x2eeb0a6) == 0xffff

# Resolve the comparison symbol from the ELF, independently of readelf output.
got = rip(ins[0x24c6691])
assert got == rip(ins[0x24c674f]) == rip(ins[0x2a43f97])
rela = q["by_name"][".rela.dyn"]
info, = [info for addr, info, _ in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if addr == got]
dynsym = q["by_name"][".dynsym"]["address"]
dynstr = q["by_name"][".dynstr"]["address"]
name = int.from_bytes(read(".dynsym", dynsym + (info >> 32)*24, 4), "little")
assert read(".dynstr", dynstr + name, 7) == b"memcmp\x00"
log(f"comparison symbol {got:#x} memcmp")

width = imm(0x2eb1de9)
stride = disp(0x2ee553b)
assert width == imm(0x2eb1e56) == imm(0x2ee569f) == imm(0x2eb1e0a) == imm(0x2eb1e69) == 20
assert imm(0x2a43f89) == imm(0x24c66b6) == imm(0x24c6746) == width
assert stride == disp(0x2ee56e0) == 1 << imm(0x2ef410b) == 1 << imm(0x2ef4112) == 1 << imm(0x2ef4119) == 32
assert all(ins[a].operands[1].size == 16 for a in (0x2ee5564, 0x2ee571b))
assert all(ins[a].operands[1].size == 4 and disp(a) == 16 for a in (0x2ee555d, 0x2ee5711))
length_at, keys_at = disp(0x2f07c37), imm(0x2f07d19)
assert (length_at, keys_at) == (0x13e, 0x60)
assert (1 + ins[0x2f07d11].operands[1].mem.scale) * ins[0x2f07d15].operands[1].mem.scale == width
assert imm(0x2ef7268) == 200
assert imm(0x2eb1de4) == 2*width + 2
prefix = imm(0x2eabb62).to_bytes(2, "little")
alphabet = literal(0x2eabb89, 16)
assert alphabet == literal(0x2eabbaa, 16) == b"0123456789abcdef" and prefix == b"0x"
shift, mask = imm(0x2eabb77), imm(0x2eabba6)
assert (shift, mask) == (4, 15) and ins[0x2ede1bd].mnemonic == "xor"
left, comma, right, quote = [bytes([imm(a)]) for a in (0x2eb1dbc, 0x2eb1e35, 0x2eb1ea3, 0x2ede1da)]
assert quote == bytes([imm(0x2ede1fd)]) and left + comma + right + quote == b'[,]"'


def body(keys):
    # Key bytes are copied in iterator order. No sorting or deduplication here.
    def field(key):
        assert len(key) == width
        chars = bytes(alphabet[n] for b in key for n in (b >> shift, b & mask))
        return quote + prefix + chars + quote
    return left + comma.join(map(field, keys)) + right


def ring(keys, head, cap, poison):
    # Generate a valid compact state, split at the end of the allocation.
    buf = bytearray([poison] * (stride * cap))
    for n, key in enumerate(keys):
        pos = ((head+n) % cap)*stride
        buf[pos:pos+width] = key
    end = head + len(keys)
    slots = list(range(head, min(cap, end))) + list(range(0, max(0, end-cap)))
    return [buf[p*stride:p*stride+width] for p in slots]


def leaf(keys, poison):
    buf = bytearray([poison] * 0x140)
    buf[keys_at:keys_at+len(keys)*width] = b"".join(keys)
    struct.pack_into("<H", buf, length_at, len(keys))
    count, = struct.unpack_from("<H", buf, length_at)
    return [buf[p:p+width] for p in range(keys_at, keys_at+count*width, width)]


out = bytearray()
nring = nleaf = nkeys = 0
for case in range(21):
    owner = bytearray([0x11] * width)
    if case:
        owner[case-1] ^= 1
    keys = [hashlib.sha256(bytes(owner) + bytes([i])).digest()[:width] for i in range(case % 11)]
    if len(keys) == 10:
        keys[:3] = [bytes(width), bytes(width-1) + b"\xab", bytes([255])*width]
    keys.sort()
    assert len(set(keys)) == len(keys)
    nkeys += len(keys)
    want = body(keys)
    for fill in (0x00, 0xa5, 0xff):
        assert body(leaf(keys, fill)) == want
        nleaf += 1
        for cap in (10, 13):
            for head in range(cap):
                assert body(ring(keys, head, cap, fill)) == want
                nring += 1
    if keys:
        for byte in range(width):
            altered = bytearray(keys[0])
            altered[byte] ^= 1
            assert body([altered, *keys[1:]]) != want
        if len(keys) > 1:
            assert body(keys[::-1]) != want
    out.extend(owner.hex().encode() + b"\t" + (b",".join(k.hex().encode() for k in keys) or b"-") + b"\t" + want + b"\n")
log(f"owners=21 keys={nkeys} ring_views={nring} leaf_views={nleaf} fills=3 expected_sha256={q['sha'](out)}")
sys.stdout.buffer.write(out)
