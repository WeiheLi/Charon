#ifndef CHARON_H
#define CHARON_H

#include "Charon_Part.h"

class Charon
{
private:
    CharonPart core;

public:
    Charon(int memory, int k = 4) : core(memory, k) {}

    int query(const char *key, const unsigned char priority, bool &is_captured)
    {
        return core.query(key, priority, is_captured);
    }

    int insert(const char *key, const unsigned char priority)
    {
        return core.insert(key, priority);
    }
};

#endif
