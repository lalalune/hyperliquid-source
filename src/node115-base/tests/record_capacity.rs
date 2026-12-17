//! Buffer thresholds at 0x14c381c, 0x1533d84 and 0x1533d9d on node #115.
use node115_base::{record_writer::RecordWriter, time::NaiveDateTime};
use std::{fs, process::Command};

#[test]
fn equal_remaining_space_and_equal_capacity() {
    const CHILD: &str = "NODE115_RECORD_CAPACITY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "equal_remaining_space_and_equal_capacity",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("LINER_FLUSH_PERIOD", "60")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let root = std::env::temp_dir().join(format!("record-capacity-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("records");
    let mut writer = RecordWriter::open(path.to_str().unwrap().to_owned());
    let time = NaiveDateTime::default();
    let block = [0x71; 0x4000];
    writer.write_record(&time, b""); // Start the gate without filling the buffer.
    writer.write_record(&time, &block[..block.len() - 1]);
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    // Enter the cold path with one byte free. The full buffer stays pending.
    writer.write_record(&time, b"q");
    writer.write_record(&time, b"");
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    writer.write_record(&time, b"x");
    assert_eq!(fs::read(&path).unwrap(), block);
    writer.flush();
    let mut expected = block.to_vec();
    expected.push(b'x');
    assert_eq!(fs::read(&path).unwrap(), expected);
    // An empty buffer and a capacity-sized record take the direct file path.
    writer.write_record(&time, &block);
    expected.extend_from_slice(&block);
    assert_eq!(fs::read(&path).unwrap(), expected);
    drop(writer);
    fs::remove_dir_all(root).unwrap();
}
