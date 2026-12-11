#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 on success, nonzero on failure. */
int ac_driver_load(void);
void ac_driver_unload(void);
int ac_driver_loaded(void);

/* Zero EPROCESS.Protection for pid. Saves previous byte in *old_prot. */
int ac_strip_protection(uint32_t pid, uint8_t *old_prot);

/* Restore previous Protection byte. */
int ac_restore_protection(uint32_t pid, uint8_t old_prot);

/* Kernel-transport ops (bypass ObRegisterCallbacks). Require driver loaded.
 * All return 0 on success. */
int ac_kernel_alloc(uint32_t pid, uint64_t size, uint64_t *out_base);
int ac_kernel_write(uint32_t pid, uint64_t dst, const void *src, uint64_t size);
int ac_kernel_protect(uint32_t pid, uint64_t addr, uint64_t size, uint32_t new_prot, uint32_t *old_prot);
int ac_kernel_create_thread(uint32_t pid, uint64_t entry, uint64_t param);

#ifdef __cplusplus
}
#endif
