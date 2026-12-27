#ifndef SWORD_LIBJAILBREAK_UTIL_H
#define SWORD_LIBJAILBREAK_UTIL_H
#include "SwordSupport.h"

typedef uintptr_t unw_word_t;
void walk_backtrace(bool (^block)(int frame_index, unw_word_t pc,
                                  unw_word_t offset, const char *symbol_name));

#endif