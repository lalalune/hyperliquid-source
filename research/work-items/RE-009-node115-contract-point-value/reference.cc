// Read a persisted fixture through the upstream RocksDB 8.1.1 pinned-slice C API.
#include <rocksdb/c.h>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

static void check(char*& error) {
    if (error) {
        std::string detail(error);
        rocksdb_free(error);
        error = nullptr;
        throw std::runtime_error(detail);
    }
}
static std::string hex(const char* p, size_t size) {
    std::ostringstream out;
    for (size_t i = 0; i < size; ++i)
        out << std::hex << std::setw(2) << std::setfill('0') << unsigned(static_cast<unsigned char>(p[i]));
    return out.str();
}
struct Directory {
    std::filesystem::path path;
    Directory() {
        std::string pattern = (std::filesystem::temp_directory_path() / "ec-read-XXXXXX").string();
        if (!mkdtemp(pattern.data())) throw std::runtime_error("mkdtemp");
        path = pattern;
    }
    ~Directory() { std::error_code ignored; std::filesystem::remove_all(path, ignored); }
};
int main() {
    Directory dir;
    char* err = nullptr;
    auto* options = rocksdb_options_create();
    rocksdb_options_set_create_if_missing(options, 1);
    auto* db = rocksdb_open(options, dir.path.c_str(), &err);
    check(err);
    auto* write = rocksdb_writeoptions_create();
    std::string designator("\xef\x01\0", 3);
    for (int i=0; i<20; ++i) designator.push_back(static_cast<char>(i));
    std::vector<std::string> values = {
        std::string("\xc4\0",2), std::string("\xc5\0\x02\x60\0",5),
        std::string("\xc6\0\0\0\x17",5)+designator,
        std::string("\xc4\x02\xef\x01",4),
    };
    for (size_t i=0; i<values.size(); ++i) {
        std::string key = "Ec" + std::string(32,static_cast<char>(i+1));
        rocksdb_put(db,write,key.data(),key.size(),values[i].data(),values[i].size(),&err);
        check(err);
    }
    std::string decoy = "Ea" + std::string(32,5);
    rocksdb_put(db,write,decoy.data(),decoy.size(),"x",1,&err); check(err);
    rocksdb_close(db);
    db = rocksdb_open_for_read_only(options,dir.path.c_str(),0,&err); check(err);
    auto* read = rocksdb_readoptions_create();
    for (int i=1; i<=5; ++i) {
        std::string key = "Ec" + std::string(32,static_cast<char>(i));
        auto* pin = rocksdb_get_pinned(db,read,key.data(),key.size(),&err);
        check(err);
        std::cout << hex(key.data(),key.size()) << ' ';
        if (pin) {
            size_t size = 0;
            const char* bytes = rocksdb_pinnableslice_value(pin,&size);
            std::cout << hex(bytes,size);
            rocksdb_pinnableslice_destroy(pin);
        } else {
            std::cout << "missing";
        }
        std::cout << '\n';
    }
    rocksdb_readoptions_destroy(read); rocksdb_writeoptions_destroy(write);
    rocksdb_close(db); rocksdb_options_destroy(options);
}
