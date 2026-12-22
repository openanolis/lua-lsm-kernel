/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Lua based LSM
 *
 * Copyright (C) 2025 The Alibaba Cloud Linux Authors.
 */

#ifndef _SECURITY_LUA_LSM_LSM_H
#define _SECURITY_LUA_LSM_LSM_H

#include <linux/list.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/msg.h>
#include <net/sock.h>
#include <linux/lsm_hooks.h>
#include <linux/spinlock.h>
#include <linux/perf_event.h>
#include <linux/lua.h>
#include "bitmap.h"
#include "kvcache.h"

/* Flag indicating whether initialization completed */
extern int lua_lsm_initialized __initdata;

#define LUA_LSM_VERSION		1

struct lsm_func_stat {
	const char *name;
	atomic_t nlsmfunc;
	bool hook_skip;
#ifdef CONFIG_SECURITY_LUA_LSM_STATS
	atomic_t count;
	atomic64_t time;        /* ns */
	atomic64_t maxtime;
#endif
};

extern struct lsm_func_stat lsm_func_stats[];

#define LSM_HOOK(RET, DEFAULT, NAME, ...)				\
	int __prepare_ ## NAME(__VA_ARGS__);				\
	void __postpone_ ## NAME(__VA_ARGS__);

#include <linux/lsm_hook_defs.h>
#undef LSM_HOOK

enum {
	#define LSM_HOOK(RET, DEFAULT, NAME, ...)	__LL_NR_ ## NAME,
	#include <linux/lsm_hook_defs.h>
	#undef LSM_HOOK
	__LL_NR_MAX
};

struct applet_shdict {
	struct list_head list;
	struct kvcache_dict dict;
	char name[];
};

enum ll_applet_state {
	LAS_STATE_LIVE,
	LAS_STATE_COMING,
	LAS_STATE_GOING,
	LAS_STATE_ZOMBIE,
};

struct lua_lsm_applet {
	const char *name;
	const char *author;
	const char *description;
	const char *license;
	int version;
	enum ll_applet_state state;
	struct list_head list;
	__BITMAP_TYPE(, uint32_t, __LL_NR_MAX) lsm_funcs;
	int nlsmfunc;
	char *chunk;
	size_t chunk_len;
	atomic_t nloaded;

	struct list_head shdicts;
	spinlock_t shdict_lock;
	atomic_t shdict_count;

	struct list_head kvnodes;
	spinlock_t kvnodes_lock;
	atomic_t kvnodes_count;

	struct dentry *dentry;

	bool disable;
};

extern struct list_head lsm_applets;
extern struct srcu_struct applets_ss;

#define TABLINE							\
	"---------------------------------------------"		\
	"---------------------------------------------"

lua_State *lvm_get(void);
void lvm_put(lua_State *L);

int applet_register(const char *code, size_t len);
int applet_unregister(const char *name);

int appletinfo_show(struct seq_file *m, void *v);

#ifdef CONFIG_SECURITY_LUA_LSM_STATS
void lvm_stats_show(struct seq_file *m);
int lsm_funcs_show(struct seq_file *m, void *v);
#endif

extern struct lsm_blob_sizes lua_lsm_blob_sizes;

struct lvm_state {
	lua_State *L;
	atomic_t refcount;
#ifdef CONFIG_SECURITY_LUA_LSM_STATS
	atomic64_t nalloc;
	atomic64_t nrealloc;
	atomic64_t nfree;
#endif
};

struct lua_lsm_task {
    struct lvm_state lvm;
	struct kvcache_dict dict;
};

static inline struct lua_lsm_task *lua_lsm_task(const struct task_struct *task)
{
	return task->security + lua_lsm_blob_sizes.lbs_task;
}

/* common object */

struct lua_lsm_object {
	struct kvcache_dict dict;
};

static inline struct lua_lsm_object *lua_lsm_cred(const struct cred *cred)
{
	return cred->security + lua_lsm_blob_sizes.lbs_cred;
}

static inline struct lua_lsm_object *lua_lsm_file(const struct file *file)
{
	return file->f_security + lua_lsm_blob_sizes.lbs_file;
}

static inline struct lua_lsm_object *lua_lsm_backingfile(const struct file *backing_file)
{
	return backing_file_security(backing_file) + lua_lsm_blob_sizes.lbs_backing_file;
}

static inline struct lua_lsm_object *lua_lsm_ib(void *ib_sec)
{
	return ib_sec + lua_lsm_blob_sizes.lbs_ib;
}

static inline struct lua_lsm_object *lua_lsm_inode(const struct inode *inode)
{
	return inode->i_security + lua_lsm_blob_sizes.lbs_inode;
}

static inline struct lua_lsm_object *lua_lsm_inode_rcu(void *inode_security)
{
	return inode_security + lua_lsm_blob_sizes.lbs_inode;
}

static inline struct lua_lsm_object *lua_lsm_sock(const struct sock *sock)
{
	return sock->sk_security + lua_lsm_blob_sizes.lbs_sock;
}

static inline struct lua_lsm_object *lua_lsm_superblock(const struct super_block *superblock)
{
	return superblock->s_security + lua_lsm_blob_sizes.lbs_superblock;
}

static inline struct lua_lsm_object *lua_lsm_ipc(const struct kern_ipc_perm *ipc)
{
	return ipc->security + lua_lsm_blob_sizes.lbs_ipc;
}

static inline struct lua_lsm_object *lua_lsm_key(const struct key *key)
{
	return key->security + lua_lsm_blob_sizes.lbs_key;
}

static inline struct lua_lsm_object *lua_lsm_msgmsg(const struct msg_msg *msg)
{
	return msg->security + lua_lsm_blob_sizes.lbs_msg_msg;
}

static inline struct lua_lsm_object *lua_lsm_ns(const struct ns_common *ns)
{
	return ns->ns_security + lua_lsm_blob_sizes.lbs_ns;
}

static inline struct lua_lsm_object *lua_lsm_perfevent(const struct perf_event *event)
{
	return event->security + lua_lsm_blob_sizes.lbs_perf_event;
}

static inline struct lua_lsm_object *lua_lsm_tun_dev(void *security)
{
	return security + lua_lsm_blob_sizes.lbs_tun_dev;
}

static inline struct lua_lsm_object *lua_lsm_bdev(const struct block_device *bdev)
{
	return bdev->bd_security + lua_lsm_blob_sizes.lbs_bdev;
}

int task_blob_init(struct task_struct *task);
void task_blob_free(struct task_struct *task);

/* lua C module */

int luaopen_kernel(lua_State *L);
int luaopen_fs(lua_State *L);
int luaopen_net(lua_State *L);
int luaopen_errno(lua_State *L);
int luaopen_capability(lua_State *L);
int luaopen_signal(lua_State *L);
int luaopen_audit(lua_State *L);

/* securityfs interface */
int ll_securityfs_applet_new(struct lua_lsm_applet *applet);
void ll_securityfs_applet_remove(struct lua_lsm_applet *applet);

int ll_securityfs_init(void);

#endif  /* ! _SECURITY_LUA_LSM_LSM_H */
