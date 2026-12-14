// Offline native control for #115's pin and read-options lifetime.
#include <assert.h>
#include <rocksdb/c.h>
#include <stdio.h>
#include <string.h>

static rocksdb_pinnableslice_t *lookup(rocksdb_t *db, const char *key) {
    rocksdb_readoptions_t *ro = rocksdb_readoptions_create();
    assert(ro);
    char *error = NULL;
    rocksdb_pinnableslice_t *pin = rocksdb_get_pinned(db, ro, key, 10, &error);
    rocksdb_readoptions_destroy(ro);
    assert(!error);
    return pin;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char key[10] = {'E', 'b', 0, 0, 0, 0, 0, 0, 0, 1};
    const char bytes[] = {'A', 0, 'B', (char)0xff};
    char *error = NULL;
    rocksdb_options_t *opts = rocksdb_options_create();
    rocksdb_options_set_create_if_missing(opts, 1);
    rocksdb_options_set_error_if_exists(opts, 1);
    rocksdb_t *db = rocksdb_open(opts, argv[1], &error);
    assert(!error && db);
    rocksdb_options_destroy(opts);
    rocksdb_writeoptions_t *wo = rocksdb_writeoptions_create();
    size_t len = 123;
    rocksdb_pinnableslice_t *missing = lookup(db, key);
    assert(!missing);
    assert(!rocksdb_pinnableslice_value(missing, &len) && len == 0);

    rocksdb_put(db, wo, key, sizeof key, "", 0, &error);
    assert(!error);
    rocksdb_pinnableslice_t *empty = lookup(db, key);
    assert(empty);
    len = 123;
    rocksdb_pinnableslice_value(empty, &len);
    assert(len == 0);
    rocksdb_pinnableslice_destroy(empty);

    rocksdb_put(db, wo, key, sizeof key, bytes, sizeof bytes, &error);
    assert(!error);
    rocksdb_pinnableslice_t *full = lookup(db, key);
    assert(full);
    rocksdb_delete(db, wo, key, sizeof key, &error);
    assert(!error && !lookup(db, key));
    const char *value = rocksdb_pinnableslice_value(full, &len);
    assert(len == sizeof bytes && value && memcmp(value, bytes, len) == 0);
    rocksdb_pinnableslice_destroy(full);
    rocksdb_writeoptions_destroy(wo);
    rocksdb_close(db);
    puts("Absent pin, stored empty value and binary pin after options release and deletion passed");
}
