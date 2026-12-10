/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_COMPAT_SUSFS_LEGACY_H
#define __KSU_COMPAT_SUSFS_LEGACY_H

/*
 * KernelSU-Next <-> SUSFS legacy ABI boundary.
 *
 * Keep SUSFS command transport and lifecycle hooks behind this interface.
 * KernelSU core call sites must not depend on SUSFS command IDs or SUSFS
 * implementation headers. The adapter implementation owns that translation.
 */

#include <linux/types.h>
#include <linux/uaccess.h>

#ifdef CONFIG_KSU_SUSFS
bool ksu_susfs_handle_legacy_reboot(int magic2, unsigned int cmd,
                                    void __user **arg);
void ksu_susfs_legacy_post_fs_data(void);
void ksu_susfs_legacy_setresuid(unsigned int new_uid);
#else
static inline bool ksu_susfs_handle_legacy_reboot(int magic2,
                                                  unsigned int cmd,
                                                  void __user **arg)
{
    return false;
}
static inline void ksu_susfs_legacy_post_fs_data(void) {}
static inline void ksu_susfs_legacy_setresuid(unsigned int new_uid) {}
#endif

#endif /* __KSU_COMPAT_SUSFS_LEGACY_H */
