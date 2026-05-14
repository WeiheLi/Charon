#ifndef PARAM_H
#define PARAM_H

#include <cstdint>
#include "BOBHash32.h"

// Flow key length in bytes. Charon stores 8 bytes per cell key, which
// covers the (src_ip, dst_ip) pair used by the reference demo. Change
// here and rebuild to use a different key width.
#define key_length 8

#endif
