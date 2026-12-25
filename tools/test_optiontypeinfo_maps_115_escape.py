"""Regression: kind-9 (string) serialize must backslash-escape.

0x60ba600 kind 9 is escape_copy 0x61d0f30 (serializer_115):
newline, carriage return, '#', ':' and '\\' are escaped.
Run from tools/: python3 test_optiontypeinfo_maps_115_escape.py
"""
import optiontypeinfo_maps_115 as maps


def check(name, offset, value, expected):
    options = {"mutable": {}, "dboptions": {offset: value}}
    got = maps.serialize(options, name)
    assert got == expected, (name, value, got, expected)


# db_log_dir at dboptions offset 0x78, wal_dir at 0x98.
check("db_log_dir", 0x78, r"C:\logs", r"C\:\\logs")
check("db_log_dir", 0x78, rb"C:\logs", r"C\:\\logs")
check("db_log_dir", 0x78, "/var/log/db#1", r"/var/log/db\#1")
check("wal_dir", 0x98, "/var/log\nnext", r"/var/log\nnext")
check("wal_dir", 0x98, "/var/log\rnext", r"/var/log\rnext")
check("wal_dir", 0x98, "/plain/path", "/plain/path")
print("ok")
