import os, sys
L = chr(123); R = chr(125); Q = chr(34)
T = os.environ["TMPDIR"]
v = sys.argv[1]
if v == "ref":
    sig = "pub fn is_ignored(ignores: &[Ignore], now: &NaiveDateTime, msg: &str) -> bool " + L
    body = "    ignores.iter().any(|ig| *now < ig.until && ig.required_matches.iter().all(|m| msg.contains(m.as_str())))"
    call = "    let now = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc(); println!(" + Q + L + R + Q + ", is_ignored(&a.0, &now, &std::env::args().next().unwrap()));"
else:
    sig = "pub fn is_ignored(ignores: &[Ignore], now: NaiveDateTime, msg: &str) -> bool " + L
    body = "    ignores.iter().any(|ig| now < ig.until && ig.required_matches.iter().all(|m| msg.contains(m.as_str())))"
    call = "    let now = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc(); println!(" + Q + L + R + Q + ", is_ignored(&a.0, now, &std::env::args().next().unwrap()));"
open(T + "/ign_" + v + ".rs", "w").write("\n" + sig + "\n" + body + "\n" + R + "\n")
open(T + "/ign_" + v + "_main.txt", "w").write(call)
