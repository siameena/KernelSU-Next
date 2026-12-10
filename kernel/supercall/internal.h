#ifndef __KSU_H_SUPERCALL_INTERNAL
#define __KSU_H_SUPERCALL_INTERNAL

#include <linux/fs.h>
#include <linux/types.h>
#include <linux/uaccess.h>

bool only_manager(void);
bool only_root(void);
bool manager_or_root(void);
bool always_allow(void);
bool allowed_for_su(void);

long ksu_supercall_handle_ioctl(const struct file *filp, unsigned int cmd,
                                void __user *argp);
void ksu_supercall_dump_commands(void);
void ksu_supercall_cleanup_state(void);

extern uint32_t ksuver_override;


#ifdef CONFIG_KSU_SUSFS
bool ksu_susfs_handle_legacy_reboot(int magic2, unsigned int cmd,
				    void __user **arg);
#endif

void ksu_susfs_legacy_post_fs_data(void);
void ksu_susfs_legacy_setresuid(unsigned int new_uid);

#endif // __KSU_H_SUPERCALL_INTERNAL
