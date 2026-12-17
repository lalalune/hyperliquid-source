use evm_rpc::handlers::storage_slot_text::{decode_storage_slot_text as decode, SlotTextError as E};
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;
fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks_exact(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(),16).unwrap()).collect()
}
#[test]
fn prior_target_numeric_vectors() {
    let mut count = 0;
    for text in [include_str!("../RE-011-storage-read-115/power-vectors.tsv"), include_str!("../RE-011-storage-read-115/decimal-vectors.tsv")] {
        for line in text.lines().skip(1) {
            let f: Vec<_> = line.split('\t').collect();
            let raw = unhex(f[2]);
            let Ok(s) = std::str::from_utf8(&raw) else { continue; };
            // Force numeric dispatch; decimal fixture lengths never select the fixed arm.
            let prefix = match f[0] { "2" => "0b", "8" => "0o", "16" => "0X", "10" => "", _=>panic!() };
            let actual = decode(&format!("{prefix}{s}"));
            match f[3] {
                "ok" => assert_eq!(actual.unwrap().as_slice(), unhex(f[4]), "{}",f[1]),
                "overflow" => assert_eq!(actual,Err(E::Overflow),"{}",f[1]),
                "invalid_digit" => assert_eq!(actual,Err(E::InvalidDigit),"{}",f[1]),
                _=>panic!(),
            }
            count += 1;
        }
    }
    println!("prior numeric vectors: {count}");
    assert_eq!(count, 43);
}
#[test]
fn fixed_arm_precedes_numeric_and_falls_back() {
    // A 64-character "0b..." spelling is valid fixed hex: b is a hex digit.
    let ambiguous = format!("0b1{}", "0".repeat(61));
    let mut fixed = [0;32]; fixed[0]=0x0b; fixed[1]=0x10;
    assert_eq!(decode(&ambiguous),Ok(fixed));
    let text = "1".repeat(64);
    assert_eq!(decode(&text), Ok([0x11;32]));
    assert_eq!(decode(&format!("0x{text}")), Ok([0x11;32]));
    assert_eq!(decode(&format!("0X{text}")), Ok([0x11;32]));
    let text = format!("{}1_0", "0".repeat(61));
    assert_eq!(text.len(),64);
    assert_eq!(decode(&text).unwrap()[31],10);
    for s in ["", "_", "0x", "0X__", "0b_", "0O"] { assert_eq!(decode(s),Ok([0;32]),"{s}"); }
    for s in ["10","0xa","0XA","0o12","0O1_2","0b1010","0B10_10"] {
        let mut expected=[0;32];expected[31]=10;assert_eq!(decode(s),Ok(expected),"{s}");
    }
    for s in ["-1","+1"," 1","1 ","0q1","0xé","0b2","0o8"] { assert!(decode(s).is_err(),"{s}"); }
}
#[test]
fn boundaries_and_error_order() {
    for bit in 0..256 {
        let input=format!("0b_1{}","0".repeat(bit));
        let mut expected=[0;32];expected[31-bit/8]=1<<(bit%8);
        assert_eq!(decode(&input),Ok(expected));
    }
    for zeros in [0,1,19,64,257,4096] {
        assert_eq!(decode(&format!("0X{}f", "0".repeat(zeros))).unwrap()[31],15);
    }
    assert_eq!(decode(&format!("0o1{}","7".repeat(85))),Ok([255;32]));
    assert_eq!(decode(&format!("0o2{}","0".repeat(85))),Err(E::Overflow));
    assert_eq!(decode(&format!("0X!1{}","0".repeat(64))),Err(E::Overflow));
    assert_eq!(decode(&format!("0X1{}!","0".repeat(64))),Err(E::InvalidDigit));
    assert_eq!(decode(&format!("{}!","9".repeat(80))),Err(E::InvalidDigit));
    assert_eq!(decode(&format!("{}!","9".repeat(95))),Err(E::Overflow));
    assert_eq!(decode("115792089237316195423570985008687907853269984665640564039457584007913129639935"),Ok([255;32]));
    assert_eq!(decode("115792089237316195423570985008687907853269984665640564039457584007913129639936"),Err(E::Overflow));
}
#[test]
fn actual_storage_handler_uses_decoded_slot() {
    let mut backend=InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut slot=[0;32];slot[31]=10;
    backend.state.sstore([0x22;20],slot,[0x99;32]);
    backend.state.sstore([0x22;20],[0x11;32],[0x88;32]);
    backend.state.sstore([0x22;20],[0;32],[0x77;32]);
    let mut server=EvmRpcServer::new(backend,ExpensiveCallLimiter::new(100,100,100.0,100.0));
    for (input,value) in [("10".to_string(),"99"),("0b1010".into(),"99"),("0o12".into(),"99"),("0x_a".into(),"99"),("1".repeat(64),"88"),("0x".into(),"77"),("".into(),"77")] {
        let request=format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["0x{}","{}"]}}"#,"22".repeat(20),input);
        let response=server.handle_http_body(request.as_bytes()).1;
        assert!(response.contains(&format!(r#""result":"0x{}""#,value.repeat(32))),"{input}: {response}");
    }
    for input in ["-1".to_string(),format!("0x1{}","0".repeat(64)),"0o8".into()] {
        let request=format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["0x{}","{}"]}}"#,"22".repeat(20),input);
        assert!(server.handle_http_body(request.as_bytes()).1.contains("-32602"));
    }
}
