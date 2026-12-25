// MIT. Exercise the public zlib macro at the two #115 inflate call sites.
#include "zlib.h"

int check_stream(z_streamp stream) {
    return inflateInit2(stream, -14);
}
