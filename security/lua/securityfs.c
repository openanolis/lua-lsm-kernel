/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Lua based LSM
 *
 * Copyright (C) 2025 The Alibaba Cloud Linux Authors.
 */

#include "debug.h"
#include <linux/security.h>
#include <linux/kstrtox.h>
#include "lsm.h"

struct lua_lsm_file {
	const char *name;
	umode_t mode;
	const struct file_operations *fops;
};

static struct dentry *applets;

static bool lua_lsm_capable(int cap)
{
	bool allow = true;
	int rc;

	/*
	 * All kernel tasks are privileged
	 */
	if (unlikely(current->flags & PF_KTHREAD))
		return true;

	rc = cap_capable(current_cred(), &init_user_ns, cap, CAP_OPT_NONE);
	if (rc < 0) {
		allow = false;
		__log_info("NO capability: cap = %d, allow=%d\n", cap, allow);
	}

	return allow;
}

static ssize_t disable_read(struct file *file, char __user *buf, size_t len,
			    loff_t *ppos)
{
	struct lua_lsm_applet *applet = file->f_inode->i_private;
	char buffer[8];
	ssize_t count;

	count = scnprintf(buffer, sizeof(buffer), "%d",
			  READ_ONCE(applet->state));
	return simple_read_from_buffer(buf, count, ppos, buffer, count);
}

static ssize_t disable_write(struct file *file, const char __user *buf,
			     size_t len, loff_t *ppos)
{
	struct lua_lsm_applet *applet = file->f_inode->i_private;
	char *buffer;
	int in_value;
	bool value;
	ssize_t count;

	if (!lua_lsm_capable(CAP_MAC_ADMIN))
		return -EPERM;

	/* No partial writes. */
	if (*ppos != 0)
		return -EINVAL;

	buffer = memdup_user_nul(buf, len);
	if (IS_ERR(buffer))
		return PTR_ERR(buffer);

	count = -EINVAL;
	if (sscanf(buffer, "%d", &in_value) != 1)
		goto out;

	count = -EEXIST;
	value = !!in_value;
	/* TODO: lock applet */
	if (applet->disable != value) {
		applet->disable = value;
		count = len;
	}

out:
	kfree(buffer);
	return count;
}

static const struct file_operations fops_disable = {
	.read	= disable_read,
	.write	= disable_write,
};

int ll_securityfs_applet_new(struct lua_lsm_applet *applet)
{
	static const struct lua_lsm_file files[] = {
		{ "disable",	0660,	&fops_disable	},	/* rw-rw---- */
		{ NULL, 0, NULL }
	};
	const struct lua_lsm_file *llf;
	struct dentry *dentry;

	dentry = securityfs_create_dir(applet->name, applets);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	applet->dentry = dentry;

	for (llf = files; llf->name; llf++) {
		dentry = securityfs_create_file(llf->name, llf->mode,
						applet->dentry, applet, llf->fops);
		if (IS_ERR(dentry)) {
			securityfs_remove(applet->dentry);
			applet->dentry = NULL;
			return PTR_ERR(dentry);
		}
	}

	return 0;
}

void ll_securityfs_applet_remove(struct lua_lsm_applet *applet)
{
	securityfs_remove(applet->dentry);
}

static int version_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%u", LUA_LSM_VERSION);
	return 0;
}

static int open_version(struct inode *inode, struct file *filp)
{
	return single_open(filp, version_show, NULL);
}

static const struct file_operations fops_version = {
	.open		= open_version,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static ssize_t applet_write(const char __user *buf, size_t len,
			    loff_t *ppos, int load)
{
	char *buffer, *p;
	int err;

	__log_info("len = %d\n", (int)len);
	if (!lua_lsm_capable(CAP_MAC_ADMIN))
		return -EPERM;

	/* No partial writes. */
	if (*ppos != 0)
		return -EINVAL;
	if (len == 0)
		return -EINVAL;

	buffer = memdup_user_nul(buf, len);
	if (IS_ERR(buffer))
		return PTR_ERR(buffer);

	__log_info("buffer = [%d] %s\n", (int)len, buffer);
	if (load) {
		/*
		 * Replace the trailing NUL with a newline to avoid a
		 * LUA_ERRSYNTAX error when the original text lacks one.
		 * NOTE: this is a workaround, not a proper fix.
		 */
		buffer[len] = '\n';

		err = applet_register(buffer, len + 1);
	} else {
		/* remove the tailing '\n' */
		p = &buffer[len - 1];
		while (p >= buffer && *p == '\n')
			*p-- = '\0';

		err = applet_unregister(buffer);
	}
	kfree(buffer);
	if (err < 0)
		return err;

	return len;
}

static ssize_t register_write(struct file *file, const char __user *buf,
			      size_t len, loff_t *ppos)
{
	return applet_write(buf, len, ppos, 1);
}

static const struct file_operations fops_register = {
	.write		= register_write,
};

static ssize_t unregister_write(struct file *file, const char __user *buf,
				size_t len, loff_t *ppos)
{
	return applet_write(buf, len, ppos, 0);
}

static const struct file_operations fops_unregister = {
	.write		= unregister_write,
};

static int open_appletinfo(struct inode *inode, struct file *filp)
{
	return single_open(filp, appletinfo_show, NULL);
}

static const struct file_operations fops_appletinfo = {
	.open		= open_appletinfo,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

#ifdef CONFIG_SECURITY_LUA_LSM_STATS

static int stats_show(struct seq_file *m, void *v)
{
	lvm_stats_show(m);
	kvcache_stats_show(m);
	return 0;
}

static int open_stats(struct inode *inode, struct file *filp)
{
	return single_open(filp, stats_show, NULL);
}

static const struct file_operations fops_stats = {
	.open		= open_stats,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int open_lsm_funcs(struct inode *inode, struct file *filp)
{
	return single_open(filp, lsm_funcs_show, NULL);
}

static const struct file_operations fops_lsm_funcs = {
	.open		= open_lsm_funcs,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

#endif

int __init ll_securityfs_init(void)
{
	static const struct lua_lsm_file files[] = {
		{ "version",	0444,	&fops_version	},	/* r--r--r-- */
		{ "register",	0220,	&fops_register	},	/* -w--w---- */
		{ "unregister",	0220,	&fops_unregister},	/* -w--w---- */
		{ "appletinfo",	0440,	&fops_appletinfo},	/* r--r----- */
#ifdef CONFIG_SECURITY_LUA_LSM_STATS
		{ "stats",	0440,	&fops_stats	},	/* r--r----- */
		{ "lsm_funcs",	0440,	&fops_lsm_funcs	},	/* r--r----- */
#endif
		{ NULL, 0, NULL }
	};
	const struct lua_lsm_file *llf;
	struct dentry *dir;
	struct dentry *dentry;
	int err;

	if (!lua_lsm_initialized)
		return 0;

	dir = securityfs_create_dir("lua", NULL);
	if (IS_ERR(dir))
		return PTR_ERR(dir);

	applets = securityfs_create_dir("applets", dir);
	if (IS_ERR(applets)) {
		err = PTR_ERR(applets);
        goto out;
	}

	for (llf = files; llf->name; llf++) {
		dentry = securityfs_create_file(llf->name, llf->mode,
						dir, NULL, llf->fops);
		if (IS_ERR(dentry)) {
			err = PTR_ERR(dentry);
			goto out;
		}
	}

	return 0;

out:
	securityfs_remove(dir);
	return err;
}
