#include <libjailbreak/util.h>

// The upstream helper symbolicates a stack on KRW failures. Symbolication is
// intentionally omitted in the standalone test app; the exploit's own log is
// the important part and remains visible in the UI.
void walk_backtrace(bool (^block)(int frame_index, unw_word_t pc,
                                  unw_word_t offset, const char *symbol_name))
{
    (void)block;
}