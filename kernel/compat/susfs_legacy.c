// SPDX-License-Identifier: GPL-2.0
/*
 * Legacy SUSFS v2.4.0 transport adapter for KernelSU-Next.
 *
 * Keep SUSFS command identifiers and dispatch out of the KernelSU supercall
 * implementation. This file is the compatibility boundary between SUSFS'
 * legacy reboot-syscall ABI and KernelSU-Next's internal hook.
 */

#include <linux/cred.h>
#include <linux/susfs.h>
#include <linux/workqueue.h>

#include "../selinux/selinux.h"

extern struct work_struct susfs_extra_works;

#include "policy/allowlist.h"
#include "supercall/internal.h"

bool ksu_susfs_handle_legacy_reboot(int magic2, unsigned int cmd,
				    void __user **arg)
{
	if (magic2 != SUSFS_MAGIC)
		return false;

	/*
	 * Match the legacy transport behavior: consume the SUSFS magic for all
	 * callers, but execute commands only for root.
	 */
	if (current_uid().val != 0)
		return true;

	switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_ADD_SUS_PATH:
		susfs_add_sus_path(arg);
		break;
	case CMD_SUSFS_ADD_SUS_PATH_LOOP:
		susfs_add_sus_path_loop(arg);
		break;
	case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
		susfs_set_sus_path_uid_filter(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
		susfs_set_hide_sus_mnts_for_non_su_procs(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	case CMD_SUSFS_ADD_SUS_KSTAT:
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
		susfs_add_sus_kstat(arg);
		break;
	case CMD_SUSFS_UPDATE_SUS_KSTAT:
		susfs_update_sus_kstat(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	case CMD_SUSFS_SET_UNAME:
		susfs_set_uname(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	case CMD_SUSFS_ENABLE_LOG:
		susfs_enable_log(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
		susfs_set_cmdline_or_bootconfig(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	case CMD_SUSFS_ADD_OPEN_REDIRECT:
		susfs_add_open_redirect(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
	case CMD_SUSFS_ADD_SUS_MAP:
		susfs_add_sus_map(arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
		susfs_set_priority_uid_filter(arg);
		break;
#endif
	case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
		susfs_set_avc_log_spoofing(arg);
		break;
	case CMD_SUSFS_SHOW_ENABLED_FEATURES:
		susfs_get_enabled_features(arg);
		break;
	case CMD_SUSFS_SHOW_VARIANT:
		susfs_show_variant(arg);
		break;
	case CMD_SUSFS_SHOW_VERSION:
		susfs_show_version(arg);
		break;
	default:
		break;
	}

	return true;
}

void ksu_susfs_legacy_post_fs_data(void)
{
	/* on_post_fs_data() has loaded/applied the KSU SELinux policy by now. */
	cache_sid();
	susfs_start_sdcard_monitor_fn();
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	susfs_parse_sus_path_app_strings();
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	susfs_parse_priority_app_strings();
#endif
}

void ksu_susfs_legacy_setresuid(unsigned int new_uid)
{
	/*
	 * Reuse KernelSU's own app policy: root-granted apps and the manager
	 * must keep the normal mount view. Isolated processes are always hidden,
	 * matching ksu_handle_umount().
	 */
	if (is_isolated_process(new_uid) ||
	    (is_appuid(new_uid) && ksu_uid_should_umount(new_uid))) {
		susfs_set_current_proc_umounted();
		schedule_work(&susfs_extra_works);
	} else {
		susfs_clear_current_proc_umounted();
	}
}
