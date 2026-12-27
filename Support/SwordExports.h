#ifndef SWORD_EXPORTS_H
#define SWORD_EXPORTS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int sword_run_exploit(const char *flavor);
int sword_get_kernel_info(uint64_t *base, uint64_t *slide);
int sword_read_kernel(uint64_t address, void *buffer, size_t size);

#ifdef __cplusplus
}
#endif

#endif