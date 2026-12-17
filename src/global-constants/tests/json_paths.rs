//! The dependency-free grammar model must accept, reject and default exactly like serde_json.
#![cfg(feature = "node-json")]
use global_constants::{parse_static_config_json, static_config::file_repr, AwsName};
use std::{env, fs, process::Command};

fn corpus() -> Vec<String> {
    let values = [
        r#""Ea""#, r#""NvMainnet3""#, r#""ea""#, r#""""#, r#""\u0045a""#, r#""\ud800""#, r#""\ud83d\ude00""#,
        r#"{"Ea":null}"#, r#"{"Ea":null,"Ec":null}"#, r#"{"Ea":[]}"#, r#"{"Ea":0}"#, r#"{"zz":null}"#,
        r#"{ "Ea" : null }"#, r#"{"Ea"}"#, "{}", "[]", "null", "true", "tru", "0", "-0", "01", "1.", "1.5e+3",
        "1e", "-", "1e999", r#"[1,[2,{"a":[]}],"\udc00"]"#, r#"{"a":1,}"#, "[1,]", "[,]", r#"{"a" 1}"#,
        r#"{1:2}"#, "\"\t\"", "\"\\q\"", "\"\\u12\"", "\"", "nul", "+1", ".5", "\u{a0}1",
    ];
    let mut docs: Vec<String> = ["", " ", "{", "[", "{}", "[]", "{,}", "[,]", "null", "1", "\"Ea\"", "{} x", "[] \n", "{}{}", "}"]
        .map(String::from)
        .to_vec();
    for v in values {
        for doc in [
            format!(r#"{{"aws_name":{v}}}"#),
            format!(r#"{{"other":{v}}}"#),
            format!(r#"{{"other":{v},"aws_name":"Ec"}}"#),
            format!(r#"{{"aws_name":"Ec","other":{v}}}"#),
            format!(r#"{{"aws_name":"Ec","aws_name":{v}}}"#),
            format!(r#"{{"\u0061ws_name":{v}}}"#),
            format!("[{v}]"),
            format!("[{v},1]"),
            format!("\t[ {v}\r\n] "),
            format!("[{v}]\x0b"),
        ] {
            docs.push(doc);
        }
    }
    docs.push(format!(r#"{{"other":{}{}}}"#, "[".repeat(300), "]".repeat(300)));
    // Every truncation of one document reaches each end-of-input path.
    let full = r#" {"o":[1.5e-2,"\u00e9\n",{"k":false}],"aws_name":{"EaTx":null}} "#;
    docs.extend((0..=full.len()).filter_map(|n| full.get(..n)).map(String::from));
    docs
}

#[test]
fn model_agrees_with_serde_json() {
    const CHILD: &str = "GLOBAL_CONSTANTS_JSON_CASE";
    if env::var_os(CHILD).is_none() {
        let home = env::temp_dir().join(format!("gc-json-{}", std::process::id()));
        fs::create_dir_all(home.join("hl")).unwrap();
        fs::write(home.join("hl/aws_name"), "RpcMainnet2").unwrap();
        let out = Command::new(env::current_exe().unwrap())
            .args(["--exact", "model_agrees_with_serde_json"])
            .env(CHILD, "1")
            .env("HOME", &home)
            .output()
            .unwrap();
        fs::remove_dir_all(home).unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        return;
    }
    let (mut accepted, mut rejected, mut differ) = (0, 0, Vec::new());
    for doc in corpus() {
        let real = serde_json::from_str::<file_repr::StaticConfig>(&doc).ok().map(|c| c.aws_name);
        let model = parse_static_config_json(&doc, || AwsName::RpcMainnet2).ok();
        if real != model {
            differ.push(format!("{doc:?}: serde_json {real:?}, model {model:?}"));
        }
        *if real.is_some() { &mut accepted } else { &mut rejected } += 1;
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert!(accepted > 60 && rejected > 200, "{accepted} accepted, {rejected} rejected");
}
