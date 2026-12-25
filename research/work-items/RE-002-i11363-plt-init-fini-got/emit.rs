#![forbid(unsafe_code)]
use std::io::{self, Read, Write};

fn parse_u64(s: &str) -> u64 {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).expect("valid hex u64")
    } else {
        s.parse::<u64>().expect("valid dec u64")
    }
}

fn push_i32_checked(out: &mut Vec<u8>, delta: i64) {
    let d = i32::try_from(delta).expect("disp32 overflow");
    out.extend_from_slice(&d.to_le_bytes());
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("read stdin");
    let mut plt_va: u64 = 0;
    let mut got_plt_va: u64 = 0;
    let mut rela_plt_offs: Vec<u64> = Vec::new();
    let mut fini_va: u64 = 0;
    let mut fini_targets: Vec<u64> = Vec::new();
    let mut init_va: u64 = 0;
    let mut init_targets: Vec<u64> = Vec::new();
    let mut got_slots: Vec<u64> = Vec::new();

    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("#") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let tag = parts.next().expect("tag");
        match tag {
            "PLT_VA" => plt_va = parse_u64(parts.next().expect("plt_va")),
            "GOT_PLT_VA" => got_plt_va = parse_u64(parts.next().expect("got_plt_va")),
            "JUMP_SLOT" => rela_plt_offs.push(parse_u64(parts.next().expect("r_offset"))),
            "FINI_VA" => fini_va = parse_u64(parts.next().expect("fini_va")),
            "FINI_TGT" => fini_targets.push(parse_u64(parts.next().expect("fini_tgt"))),
            "INIT_VA" => init_va = parse_u64(parts.next().expect("init_va")),
            "INIT_TGT" => init_targets.push(parse_u64(parts.next().expect("init_tgt"))),
            "GOT_SLOT" => got_slots.push(parse_u64(parts.next().expect("got_slot"))),
            other => panic!("unknown tag: {other}"),
        }
    }

    let mut out: Vec<u8> = Vec::new();

    // 1. .plt: PLT0 (16 B) + N * PLT[i] (16 B) — standard x86-64 ELF / rust-lld encoding
    out.extend_from_slice(&[0xff, 0x35]);
    push_i32_checked(&mut out, (got_plt_va + 8) as i64 - (plt_va + 6) as i64);
    out.extend_from_slice(&[0xff, 0x25]);
    push_i32_checked(&mut out, (got_plt_va + 16) as i64 - (plt_va + 12) as i64);
    out.extend_from_slice(&[0x0f, 0x1f, 0x40, 0x00]);
    for (idx, &r_off) in rela_plt_offs.iter().enumerate() {
        let pc = plt_va + 16 * (idx as u64 + 1);
        out.extend_from_slice(&[0xff, 0x25]);
        push_i32_checked(&mut out, r_off as i64 - (pc + 6) as i64);
        out.push(0x68);
        out.extend_from_slice(&(idx as u32).to_le_bytes());
        out.push(0xe9);
        push_i32_checked(&mut out, plt_va as i64 - (pc + 16) as i64);
    }

    // 2. .fini_array disk bytes (8 zero bytes per explicit-addend RELA slot)
    out.resize(out.len() + fini_targets.len() * 8, 0u8);

    // 3. .init_array disk bytes (8 zero bytes per explicit-addend RELA slot)
    out.resize(out.len() + init_targets.len() * 8, 0u8);

    // 4. .rela.dyn Elf64_Rela records (R_X86_64_RELATIVE = 8) for .fini_array then .init_array
    let mut relas: Vec<(u64, u64)> = Vec::new();
    for (i, &tgt) in fini_targets.iter().enumerate() {
        relas.push((fini_va + (i as u64) * 8, tgt));
    }
    for (i, &tgt) in init_targets.iter().enumerate() {
        relas.push((init_va + (i as u64) * 8, tgt));
    }
    relas.sort_by_key(|&(off, _)| off);
    for (r_off, r_add) in relas {
        out.extend_from_slice(&r_off.to_le_bytes());
        out.extend_from_slice(&8u64.to_le_bytes()); // R_X86_64_RELATIVE
        out.extend_from_slice(&r_add.to_le_bytes());
    }

    // 5. .got disk bytes (8 zero bytes per already-registered explicit-addend .rela.dyn slot)
    out.resize(out.len() + got_slots.len() * 8, 0u8);

    io::stdout().write_all(&out).expect("write stdout");
}
