from static115 import bases, check, compare, decode, imm, quotient, slot

cases = {}
for j, base in enumerate(bases):
    helper = (0x2c4eed0, 0x55bb950, 0x55bba20)[j]
    submit = (0x2608d60, 0x5208530, 0x5208370)[j]
    h = decode(base, 4040, [(0x1e6,0x1f3),(0x5fd,0x662),(0xb3b,0xbd6),
                            (0xc67,0xc8e),(0xdd1,0xe53)])
    a = decode(helper, 207, [(0,207)])

    def handler(c):
        assert imm(c[0x63d]) == 10000 and c[0x644].mnemonic == "jbe"
        assert c[0xb5e].disp == 8 and c[0xb5e].operands[1].size == 4
        assert imm(c[0xb85]) == 16 and imm(c[0xb8f]) == base+0xb56
        assert imm(c[0xb70]) == helper and imm(c[0xba7]) == submit
        assert imm(c[0xb7a]) == 418 and imm(c[0xb7f]) == base+0xdd1
        assert imm(c[0x64a]) == 344 and imm(c[0xe2d]) == 15
        assert imm(c[0xbc1]) == imm(c[0xe4a]) == 4
        assert slot(c[0xbc7]) == slot(c[0x1e8]) == 0x64df4a0
        assert c[0xbcf].op_str == "ecx, ecx" and c[0xc81].op_str == "cl, cl"
        assert imm(c[0xc83]) == base+0x94e and c[0xc83].mnemonic == "je"

    def guard(c):
        assert c[0xd].disp == (0x1330 if j == 2 else 0x7c0)
        assert c[0x14].disp == 0x90 and slot(c[0x23]) == 0x64e5b38
        assert imm(c[0x2d]) == imm(c[0xc1]) == 418
        assert imm(c[0x34]) == 1 and c[0x34].operands[0].size == 4
        assert imm(c[0x3b]) == 372 and imm(c[0xc8]) == 342
        assert c[0xb1].mnemonic == "mul" and imm(c[0xbb]) == helper+0xc8
        quotient(c,0xa4,0xb4)

    check(h, handler, [(x,-1) for x in (0x63d,0xb5e,0xb85,0xb70,0xba7,0xb7a,0xbc1,0xbc7,0xc83)])
    check(a, guard, [(x,-1) for x in (0xd,0x23,0x34,0x3b,0xb4,0xc8)]+[(0xa4,2)])
    group = quotient(a,0xa4,0xb4)
    ok = imm(a[0x2d])
    for n in (0,1,3,10000,10001):
        for cap in (n,n+5):
            for tag,kind,index,dex in [(ok,0,9999,0),(ok,2,10000,1),(ok,1,10000,0),
                                       (9,1,0,1),(ok,0,9999,1),(ok,0,2**64-1,(2**64-1)//10000)]:
                stop = n//2
                visited = 0
                if n > imm(h[0x63d]):
                    error = imm(h[0x64a])
                else:
                    error = 0
                    for offset in range(0,n<<imm(h[0xb50]),imm(h[0xb85])):
                        visited += 1
                        if offset//16 != stop:
                            continue
                        if tag != ok:
                            error = tag
                        elif kind == imm(a[0x34]):
                            error = imm(a[0x3b])
                        elif group(index) != dex:
                            error = imm(a[0xc8])
                        if error:
                            break
                args = n,cap,tag,kind,index,dex,stop
                row = f"{visited} {error} {int(not error)} {int(bool(cap))} {cap<<imm(h[0xbc1])}"
                assert cases.setdefault(args,row) == row

compare("batch16", r"""
fn main() {
 for line in std::io::stdin().lines() {
    let z: Vec<u64> = line.unwrap().split_whitespace().map(|s| s.parse().unwrap()).collect();
    let rows: Vec<_> = (0..z[0]).map(|i| {
        let mut r = [255;16];
        r[8..12].copy_from_slice(&(i as u32).to_le_bytes());
        r
    }).collect();
    let mut seen = 0;
    let mut sent = false;
    let mut freed = None;
    let result = batch(z[5], &rows, (z[1],123), |asset| {
        assert_eq!(asset as u64, seen);
        seen += 1;
        if asset as u64 != z[6] {Ok((0,z[5]*10000))}
        else if z[2] == 418 {Ok((z[3] as u32,z[4]))}
        else {Err(z[2] as u16)}
    }, |s| {assert_eq!(s,rows); sent = true; 99}, |p,b| {
        assert_eq!(p,123); freed=Some(b)
    });
    let tag = match result {Outcome::Forward(99)=>0, Outcome::Reject(t)=>t,_=>panic!()};
    println!("{} {} {} {} {}",seen,tag,sent as u8,freed.is_some() as u8,freed.unwrap_or(0));
 }
}
""", cases)
