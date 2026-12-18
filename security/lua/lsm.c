/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Lua based LSM
 *
 * Copyright (C) 2025 The Alibaba Cloud Linux Authors.
 */

#define pr_fmt(fmt)	"lua-lsm: " fmt

#include "debug.h"
#include <linux/init.h>
#include <linux/bitops.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/printk.h>
#include <linux/compiler.h>
#include <linux/rwlock.h>
#include <linux/cred.h>
#include <linux/syscalls.h>	/* for __MAP */
#include <linux/timekeeping.h>	/* for ktime_get */
#include <linux/lsm_hooks.h>
#include <uapi/linux/lsm.h>
#include <linux/lua.h>
#include <linux/lualib.h>
#include <linux/lauxlib.h>
#include "lsm.h"
#include "lua_object.h"
#include "lsm_defs.h"

#ifdef DEBUG

bool lua_lsm_debug = true;

static int __init disable_debug(char *str)
{
	lua_lsm_debug = false;
	return 1;
}
__setup("lua.nodebug", disable_debug);

#endif	/* ! DEBUG */

/* Flag indicating whether initialization completed */
int lua_lsm_initialized __initdata;

static int lua_state_alloc(struct lvm_state *lvm);

/********************************* lsm hook *********************************/

struct list_head lsm_applets = LIST_HEAD_INIT(lsm_applets);
static DEFINE_MUTEX(applets_mutex);
DEFINE_SRCU(applets_ss);

struct lsm_func_stat lsm_func_stats[] = {
	#define LSM_HOOK(RET, DEFAULT, NAME, ...)			\
		{ .name = #NAME, .nhooks = ATOMIC_INIT(0), .hook_skip = false },

	#include <linux/lsm_hook_defs.h>
	#undef LSM_HOOK
	{ NULL }
};

/* LSM weak funcs */
#define LSM_HOOK(RET, DEFAULT, NAME, ...)				\
	int __weak __prepare_ ## NAME(__VA_ARGS__)			\
	{								\
		return 0;						\
	}								\
	void __weak __postpone_ ## NAME(__VA_ARGS__)			\
	{								\
	}

#include <linux/lsm_hook_defs.h>
#undef LSM_HOOK

/********************************** stats **********************************/

/* Used by applet unregister */
static atomic_t vm_nusage = ATOMIC_INIT(0);

#ifdef CONFIG_SECURITY_LUA_LSM_STATS

static atomic_t vm_nalloc = ATOMIC_INIT(0);
static atomic_t vm_nfree = ATOMIC_INIT(0);
static atomic64_t mem_nalloc = ATOMIC64_INIT(0);
static atomic64_t mem_nrealloc = ATOMIC64_INIT(0);
static atomic64_t mem_nfree = ATOMIC64_INIT(0);
static atomic_t mem_total = ATOMIC_INIT(0);
static atomic_t mem_minimum = ATOMIC_INIT(INT_MAX);
static atomic_t mem_maximum = ATOMIC_INIT(0);

static void lvm_stats_vmalloc(void)
{
	atomic_inc(&vm_nalloc);
	atomic_inc(&vm_nusage);
}

static void lvm_stats_vmfree(void)
{
	atomic_inc(&vm_nfree);
	atomic_dec(&vm_nusage);
}

static void lvm_stats_memalloc(struct lvm_state *lvm, void *ptr,
			       size_t osize, size_t nsize)
{
	lua_State *L = lvm->L;
	int minimum, maximum, nbytes;

	if (nsize == 0) {
		atomic64_inc(&mem_nfree);
		atomic64_inc(&lvm->nfree);
		atomic_sub((int)osize, &mem_total);
	} else {
		if (ptr) {
			atomic64_inc(&mem_nrealloc);
			atomic64_inc(&lvm->nrealloc);
		} else {
			atomic64_inc(&mem_nalloc);
			atomic64_inc(&lvm->nalloc);
		}

		atomic_add(nsize - osize, &mem_total);
	}

	if (!L)
		return;

	minimum = atomic_read(&mem_minimum);
	maximum = atomic_read(&mem_maximum);
	/*
	 * XXX Notes: There may be a deadlock risk if internal lua_lock()
	 * is actually used. The current architecture does not use locking,
	 * so lua_gc() is fine here.
	 */
	nbytes = lua_gc(L, LUA_GCCOUNT, 0) * 1024 + lua_gc(L, LUA_GCCOUNTB, 0);
	atomic_cmpxchg(&mem_minimum, minimum, min(minimum, nbytes));
	atomic_cmpxchg(&mem_maximum, maximum, max(maximum, nbytes));
}

void lvm_stats_show(struct seq_file *m)
{
	int nusage = atomic_read(&vm_nusage);
	int total = atomic_read(&mem_total);
	int average = nusage ? total / nusage : 0;

	seq_printf(m, "lvm.nalloc:\t%12d\n", atomic_read(&vm_nalloc));
	seq_printf(m, "lvm.nfree:\t%12d\n", atomic_read(&vm_nfree));
	seq_printf(m, "lvm.nusage:\t%12d\n", nusage);
	seq_printf(m, "lmem.nalloc:\t%12lld\n", atomic64_read(&mem_nalloc));
	seq_printf(m, "lmem.nrealloc:\t%12lld\n", atomic64_read(&mem_nrealloc));
	seq_printf(m, "lmem.nfree:\t%12lld\n", atomic64_read(&mem_nfree));
	seq_printf(m, "lmem.total:\t%12d\n", total);
	seq_printf(m, "lmem.average:\t%12d\n", average);
	seq_printf(m, "lmem.minimum:\t%12d\n", atomic_read(&mem_minimum));
	seq_printf(m, "lmem.maximum:\t%12d\n", atomic_read(&mem_maximum));
}

int lsm_funcs_show(struct seq_file *m, void *v)
{
	struct lsm_func_stat *stat;
	int idx = 1;

	seq_printf(m, "stats for lua-lsm (ns)\n");
	seq_printf(m, "%3s %-28s %4s %12s %15s %10s %12s\n",
		   "num", "name", "nlsm", "count", "total", "average", "maxtime");
	seq_printf(m, "%s\n", TABLINE);

	for (stat = lsm_func_stats; stat->name; stat++) {
		if (!stat->hook_skip) {
			int n = atomic_read(&stat->count);
			s64 total = atomic64_read(&stat->time);
			s64 maxtime = atomic64_read(&stat->maxtime);

			seq_printf(m, "%3d %-28s %4d %12d %15llu %10llu %12llu\n",
				   idx, stat->name, atomic_read(&stat->nhooks),
				   n, total, n ? total / n : 0, maxtime);
		} else {
			seq_printf(m, "%3d %-28s    -\n", idx, stat->name);
		}
		idx++;
	}
	return 0;
}

#else

static inline void lvm_stats_vmalloc(void)
{
	atomic_inc(&vm_nusage);
}

static inline void lvm_stats_vmfree(void)
{
	atomic_dec(&vm_nusage);
}

static inline void lvm_stats_memalloc(struct lvm_state *lvm, void *ptr,
				      size_t osize, size_t nsize)
{
}

#endif

/********************************** lvm **********************************/

static DEFINE_PER_CPU(struct lvm_state *, irq_lvms);

static lua_State *
lvm_get_from_task(const struct task_struct *task, bool exclusive)
{
	struct lua_lsm_task *llt = lua_lsm_task(task);
	struct lvm_state *lvm = &llt->lvm;
	int err;
	int n;

	n = refcount_acquire(&lvm->refcount);
	if (exclusive && n != 1)
		goto out;

	WARN_ON(n != 1);
	KASSERT(n == 1, ("<%s> Lua VM is reused, refcount = %d\n",
			 task->comm, n));

	if (!lvm->L) {
		err = lua_state_alloc(lvm);
		if (err)
			goto out;
	}

	return lvm->L;

out:
	refcount_release(&lvm->refcount);
	return NULL;
}

static void lvm_put_to_task(const struct task_struct *task, lua_State *L)
{
	struct lua_lsm_task *llt = lua_lsm_task(task);
	struct lvm_state *lvm = &llt->lvm;
	int n = refcount_release(&lvm->refcount);

	KASSERT(n == 0, ("<%s> Lua VM is reused, refcount = %d\n",
		task->comm, n));
	WARN_ON(lvm->L != L);
}

lua_State *lvm_get(void)
{
	BUG_ON(in_nmi() || in_hardirq());

	if (in_task())
		return lvm_get_from_task(current, false);
	else
		return get_cpu_var(irq_lvms)->L;
}

void lvm_put(lua_State *L)
{
	if (in_task())
		lvm_put_to_task(current, L);
	else
		put_cpu_var(irq_lvms);
}

/********************************** sandbox **********************************/

static int shared_dict_index(lua_State *L)
{
	const char *name = luaL_checkstring(L, 2);
	struct applet_shdict *shdict, *tmp;
	struct lua_lsm_applet *applet;
	int found = 0;

	__log_info_ratelimited("READ shared table, [%s] %s\n",
			       luaL_typename(L, 2),
			       lua_tostring(L, 2) ?: "(null)");

	lua_pushlightuserdata(L, APPLET_KEY);
	lua_gettable(L, LUA_ENVIRONINDEX);	/* env.APPLET_KEY */
	if (!lua_islightuserdata(L, -1)) {
		__log_err("NO fenv applet\n");
		return 0;
	}
	applet = lua_touserdata(L, -1);

	rcu_read_lock();
	list_for_each_entry_rcu(shdict, &applet->shdicts, list) {
		if (strcmp(shdict->name, name) == 0) {
			found = 1;
			break;
		}
	}
	rcu_read_unlock();

	if (!found) {
		unsigned long flags;
		size_t l = strlen(name);

		shdict = kmalloc(struct_size(shdict, name, l + 1),
				 lua_lsm_gfp());
		if (!shdict) {
			__log_err("No memory\n");
			return 0;
		}
		kvcache_dict_init(&shdict->dict);
		memcpy(shdict->name, name, l);
		shdict->name[l] = '\0';

		spin_lock_irqsave(&applet->shdict_lock, flags);
		list_for_each_entry(tmp, &applet->shdicts, list) {
			if (strcmp(tmp->name, name) == 0) {
				found = 1;
				break;
			}
		}
		if (!found) {
			atomic_inc(&applet->shdict_count);
			list_add_tail_rcu(&shdict->list, &applet->shdicts);
		}
		spin_unlock_irqrestore(&applet->shdict_lock, flags);

		if (found) {
			kvcache_dict_free(&shdict->dict);
			kfree(shdict);

			shdict = tmp;
		}
	}

	/* shared[name] = shdict */
	lua_pushvalue(L, 2);
	*newshdict(L) = &shdict->dict;
	lua_rawset(L, 1);

	lua_settop(L, 2);
	lua_rawget(L, 1);
	return 1;
}

static int shared_dict_newindex(lua_State *L)
{
	__log_err("Invalid operation: WRITE shared table, [%s] %s - [%s] %s\n",
		  luaL_typename(L, 2), lua_tostring(L, 2) ?: "(null)",
		  luaL_typename(L, 3), lua_tostring(L, 3) ?: "(null)");
	return 0;
}

static int applet_env_newindex(lua_State *L)
{
	/* args: t, k, v */
	__log_warn("Warning: set global variable, [%s] %s - [%s] %s\n",
		   luaL_typename(L, 2), lua_tostring(L, 2) ?: "(null)",
		   luaL_typename(L, 3), lua_tostring(L, 3) ?: "(null)");

	/* XXX: t[k] = v, Warning it, but still perform assignment */
	lua_rawset(L, 1);
	return 0;
}

static int applet_load(lua_State *L, struct lua_lsm_applet *applet)
{
	int err;

	lua_newtable(L);			/* env */
	lua_pushvalue(L, -1);
	lua_replace(L, LUA_ENVIRONINDEX);

	/* Must be after lua_replace(LUA_ENVIRONINDEX) to ensure correct env */
	lua_pushlightuserdata(L, APPLET_KEY);
	lua_pushlightuserdata(L, applet);
	lua_settable(L, -3);			/* env.APPLET_KEY = applet */
	*newtask_nomain(L) = current;
	lua_setfield(L, -2, "current");		/* env.current = current */

	lua_newtable(L);			/* shared table */
	lua_createtable(L, 0, 2);		/* shared metatable */
	lua_pushcfunction(L, shared_dict_index);
	lua_setfield(L, -2, "__index");
	lua_pushcfunction(L, shared_dict_newindex);
	lua_setfield(L, -2, "__newindex");
	lua_setmetatable(L, -2);		/* setmetatable(shared, mt) */
	lua_setfield(L, -2, "shared");		/* env.shared = shared */

	/* setmetatable(env, { __index = _G, __newindex = func }) */
	lua_createtable(L, 0, 2);		/* metatable */
	lua_pushvalue(L, LUA_GLOBALSINDEX);
	lua_setfield(L, -2, "__index");		/* metatable.__index = _G */
	lua_pushcfunction(L, applet_env_newindex);
	lua_setfield(L, -2, "__newindex");	/* metatable.__newindex = func */
	lua_setmetatable(L, -2);		/* setmetatable(env, metatable) */

	lua_pushcfunction(L, lua_traceback);
	err = luaL_loadbuffer_wrap(L, applet->chunk,
				   applet->chunk_len, applet->name);
	if (err) {
		lua_pop(L, 2);
		return err;
	}

	/* stack: [env, traceback, modfunc] */
	lua_pushvalue(L, -3);
	lua_setfenv(L, -2);			/* setfenv(modfunc, env) */

	err = lua_pcall_wrap(L, 0, 1, -2);
	if (err) {
		lua_pop(L, 2);
		return err;
	}

	/* stack: [env, traceback, _M] */
	if (!lua_istable(L, -1)) {
		__log_err("applet <%s> is not a table: top = %d [%s]\n",
			  applet->name, lua_gettop(L), luaL_typename(L, -1));
		lua_pop(L, 3);
		return -EBADF;
	}

	lua_remove(L, -2);			/* remove traceback */
	lua_remove(L, -2);			/* remove env */
	/* NO error, only _M is returned */
	return 0;
}

static int lua_applets_index(lua_State *L)
{
	const char *key = luaL_checkstring(L, 2);
	struct lua_lsm_applet *applet;
	int err;

	/* applet queries are always run with a read lock */
	list_for_each_entry_srcu(applet, &lsm_applets, list,
				 srcu_read_lock_held(&applets_ss)) {
		if (strcmp(applet->name, key) != 0)
			continue;

		err = applet_load(L, applet);
		if (err) {
			__log_err("load: %s, err = %d, top = %d\n",
				  key, err, lua_gettop(L));
			return 0;
		}

		lua_insert(L, -2);
		lua_pushvalue(L, -2);
		/* stack: [table, _M, key, _M] */
		lua_rawset(L, 1);		/* table[key] = _M */

		atomic_inc(&applet->nloaded);
		return 1;			/* return the _M */
	}

	__log_err("'%s' NOT found, top = %d\n", key, lua_gettop(L));
	return 0;
}

/*
 * When LuaVM is destroyed, iterate over the applets loaded in the VM
 * and update the load count in the applet.
 */
static void lua_applets_free(struct task_struct *task, lua_State *L)
{
	struct lua_lsm_applet *applet;

	lua_getfield(L, LUA_REGISTRYINDEX, "_APPLETS");
	if (!lua_istable(L, -1)) {
		lua_pop(L, 1);
		return;
	}

	list_for_each_entry_srcu(applet, &lsm_applets, list,
				srcu_read_lock_held(&applets_ss)) {
		lua_pushstring(L, applet->name);
		lua_rawget(L, -2);
		if (lua_istable(L, -1)) {
			atomic_dec(&applet->nloaded);
			__log_info("<%s>: %d-%d freed applet <%s>, nloaded = %d\n",
				   task->comm, task_tgid_nr(task), task_pid_nr(task),
				   applet->name, atomic_read(&applet->nloaded));
		}
		lua_pop(L, 1);
	}
	lua_pop(L, 1);
}

/********************************** Lua VM **********************************/

static const luaL_Reg builtinlibs[] = {
	{ "kernel",	luaopen_kernel		},
	{ "fs",		luaopen_fs		},
	{ "net",	luaopen_net		},
	{ "errno",	luaopen_errno		},
	{ "capability",	luaopen_capability	},
	{ "signal",	luaopen_signal		},
	{ "audit",	luaopen_audit		},
	{ NULL, NULL }
};

static void lualibs_openall(lua_State *L)
{
	const luaL_Reg *lib;

	/* TODO: loaded if needed */
	for (lib = builtinlibs; lib->func; lib++) {
		luaL_requiref(L, lib->name, lib->func, 0);
		lua_pop(L, 1);
	}
}

static int ll_require(lua_State *L)
{
	const char *modname = luaL_checkstring(L, 1);

	luaL_findtable(L, LUA_REGISTRYINDEX, "_LOADED", 1);
	lua_getfield(L, -1, modname);		/* _LOADED[modname] */
	return 1;
}

static void *lvm_alloc(void *ud, void *ptr, size_t osize, size_t nsize)
{
	lvm_stats_memalloc(ud, ptr, osize, nsize);

	if (nsize == 0) {
		kfree(ptr);
		return NULL;
	} else {
		return krealloc(ptr, nsize, lua_lsm_gfp());
	}
}

static int lvm_panic(lua_State *L)
{
	(void)L;	/* to avoid warnings */

	pr_err("PANIC: unprotected error in call to Lua API (%s), top = %d\n",
	       lua_tostring(L, -1), lua_gettop(L));
	return 0;
}

static int lvm_pmain(lua_State *L)
{
	luaL_openlibs(L);

	/* open builtin libraries */
	lualibs_openall(L);

	/* shared dict init */
	shdict_init(L);

	lua_gc(L, LUA_GCRESTART, 0);

	/* _G._G = nil, remove global variable _G */
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "_G");

	/* Remove undocumented newproxy() so applets cannot attach __gc. */
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "newproxy");

	/* Save debug.traceback for internal lua_traceback(), then drop debug. */
	lua_getfield(L, LUA_GLOBALSINDEX, LUA_DBLIBNAME);
	if (lua_istable(L, -1)) {
		lua_getfield(L, -1, "traceback");
		if (lua_isfunction(L, -1))
			lua_setfield(L, LUA_REGISTRYINDEX, LUA_TRACEBACK);
		else
			lua_pop(L, 1);
	}
	lua_pop(L, 1);

	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, LUA_DBLIBNAME);

	lua_getfield(L, LUA_REGISTRYINDEX, "_LOADED");
	if (lua_istable(L, -1)) {
		lua_pushnil(L);
		lua_setfield(L, -2, "_G");
		lua_pushnil(L);
		lua_setfield(L, -2, LUA_DBLIBNAME);
	}
	lua_pop(L, 1);

	/* Prevent applets from recovering or replacing the thread global env. */
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "getfenv");
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "setfenv");

	/* Disallow runtime code/bytecode loading and bytecode dumping. */
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "load");
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "loadstring");

	lua_getfield(L, LUA_GLOBALSINDEX, LUA_STRLIBNAME);
	if (lua_istable(L, -1)) {
		lua_pushnil(L);
		lua_setfield(L, -2, "dump");
	}
	lua_pop(L, 1);

	/* Keep VM garbage collection under kernel control. */
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "collectgarbage");
	lua_pushnil(L);
	lua_setfield(L, LUA_GLOBALSINDEX, "gcinfo");

	lua_pushcfunction(L, ll_require);
	lua_setglobal(L, "require");

	/*
	 * Always keep the following four immutable fields on the stack,
	 * to avoid rebuilding this argument on repeated LSM calls.
	 *
	 * stack: [traceback, thread, env, _APPLETS]
	 */
	lua_pushcfunction(L, lua_traceback);
	lua_pushthread(L);
	lua_getfenv(L, -1);			/* save thread.fenv */

	/* build _APPLETS table with metatable */
	lua_newtable(L);			/* _APPLETS table */
	lua_createtable(L, 0, 1);		/* metatable */
	lua_pushcfunction(L, lua_applets_index); /* TODO: pass it as args */
	lua_setfield(L, -2, "__index");		/* metatable.__index = func */
	/* setmetatable(_APPLETS, metatable) */
	lua_setmetatable(L, -2);
	lua_pushvalue(L, -1);
	lua_setfield(L, LUA_REGISTRYINDEX, "_APPLETS");

	/* return four immutable fields */
	return 4;
}

static int lua_state_alloc(struct lvm_state *lvm)
{
	lua_State *L;
	int status;

	L = lua_newstate(lvm_alloc, lvm);
	if (!L)
		return -ENOMEM;

	lvm->L = L;
	lua_atpanic(L, lvm_panic);
	lua_gc(L, LUA_GCSTOP, 0);

	lua_pushcfunction(L, lvm_pmain);
	status = lua_pcall(L, 0, 4, 0);
	if (status != 0) {
		__log_err("pcall: status = %d, top = %d, %s\n",
			  status, lua_gettop(L), lua_tostring(L, -1));

		lua_close(L);
		lvm->L = NULL;
		return -EFAULT;
	}

	lvm_stats_vmalloc();
	return 0;
}

static void lua_state_free(struct lvm_state *lvm)
{
	lvm_stats_vmfree();
	lua_close(lvm->L);
	lvm->L = NULL;
}

/********************************** applet **********************************/

static int lvm_writer(lua_State *L, const void *b, size_t size, void *B)
{
	(void)L;
	luaL_addlstring((luaL_Buffer *)B, (const char *)b, size);
	return 0;
}

static void lua_lsm_applet_free(struct lua_lsm_applet *applet)
{
	kfree(applet->chunk);
	kfree(applet->name);
	kfree(applet->author);
	kfree(applet->description);
	kfree(applet->license);
	kfree(applet);
}

int applet_register(const char *code, size_t len)
{
	struct lua_lsm_applet *applet, *m;
	struct lvm_state lvm;
	lua_State *L;
	luaL_Buffer B;
	const char *chunk;
	size_t chunk_len;
	int found = 0;
	int i;
	int status;
	int err;

	if (len > 0 && code[0] == LUA_SIGNATURE[0]) {
		__log_err("precompiled Lua bytecode is not allowed\n");
		return -EINVAL;
	}

	memset(&lvm, 0, sizeof(struct lvm_state));
	err = lua_state_alloc(&lvm);
	if (err)
		return err;

	L = lvm.L;
	lua_pushcfunction(L, lua_traceback);
	err = luaL_loadbuffer_wrap(L, code, len, "<lua-lsm:loader>");
	if (err)
		goto err_free_lua;

	/* TODO: run in sandbox, record the `require` lua modules */
	/* stack: [traceback, func] */
	err = lua_pcall_wrap(L, 0, 1, -2);
	if (err)
		goto err_free_lua;
	if (!lua_istable(L, -1)) {
		__log_err("pcall: top = %d [%s]\n",
			  lua_gettop(L), luaL_typename(L, -1));
		err = -EBADF;
		goto err_free_lua;
	}
	__log_info("lua applet loaded, top = %d\n", lua_gettop(L));

	err = -ENOMEM;
	applet = kzalloc(sizeof(*applet), GFP_KERNEL);
	if (!applet)
		goto err_free_lua;

	WRITE_ONCE(applet->state, LAS_STATE_COMING);
	__BITMAP_ZERO(&applet->hookfuncs);

	/* traversal the result table */
	err = -EINVAL;
	lua_pushnil(L);
	while (lua_next(L, -2) != 0) {
		static const struct {
			const char *field;
			int type;
			int offset;
		} fields[] = {
			{ "name",        LUA_TSTRING, offsetof(struct lua_lsm_applet, name) },
			{ "author",      LUA_TSTRING, offsetof(struct lua_lsm_applet, author) },
			{ "description", LUA_TSTRING, offsetof(struct lua_lsm_applet, description) },
			{ "license",     LUA_TSTRING, offsetof(struct lua_lsm_applet, license) },
			{ "version",     LUA_TNUMBER, offsetof(struct lua_lsm_applet, version) },
			{ NULL }
		};
		const char *key, *s;
		char *p;

		if (!lua_isstring(L, -2)) {
			__log_err("applet table index must be a string\n");
			lua_pop(L, 1);
			continue;
		}

		key = lua_tostring(L, -2);

		for (i = 0; fields[i].field; i++) {
			if (strcmp(key, fields[i].field) != 0)
				continue;

			if (lua_type(L, -1) != fields[i].type) {
				__log_err("field '%s' must be a %s\n",
					  key, lua_typename(L, fields[i].type));
				break;
			}

			p = (char *)applet + fields[i].offset;
			switch (lua_type(L, -1)) {
			case LUA_TSTRING:
				s = lua_tostring(L, -1);
				*(const char **)p = kstrdup(s, GFP_KERNEL);
				if (!*(const char **)p) {
					err = -ENOMEM;
					goto err_free_applet;
				}
				break;
			case LUA_TNUMBER:
				*(int *)p = (int)lua_tointeger(L, -1);
				break;
			}
			break;
		}

		if (!fields[i].field) {
			for (i = 0; lsm_func_stats[i].name; i++) {
				if (strcmp(lsm_func_stats[i].name, key) != 0)
					continue;

				if (lsm_func_stats[i].hook_skip) {
					__log_err("func '%s' is not supported\n", key);
					break;
				}

				if (!lua_isfunction(L, -1)) {
					__log_err("field '%s' must be a function\n", key);
					break;
				}

				applet->nhooks += 1;
				__BITMAP_SET(i, &applet->hookfuncs);

				__log_info("hookfunc = %s\n", key);
				break;
			}

			if (!lsm_func_stats[i].name)
				__log_warn("field '%s' is unknown\n", key);
		}

		/* removes 'value'; keeps 'key' for next iteration */
		lua_pop(L, 1);
	}

	if (!applet->name)
		goto err_free_applet;

	/* Recompile with the new name */
	err = luaL_loadbuffer_wrap(L, code, len, applet->name);
	if (err)
		goto err_free_applet;

	/* dump function */
	luaL_checktype(L, -1, LUA_TFUNCTION);
	luaL_buffinit(L, &B);
	status = lua_dump(L, lvm_writer, &B);
	if (status != 0) {
		__log_err("dump: unable to dump the function\n");
		err = -EFAULT;
		goto err_free_applet;
	}
	luaL_pushresult(&B);
	/* stack: [traceback, _M, func, chunk] */
	chunk = lua_tolstring(L, -1, &chunk_len);
	__log_info("[%s] compiled, source_len = %d, chunk_len = %d\n",
		   applet->name, (int)len, (int)chunk_len);

	applet->chunk = kmalloc(chunk_len, GFP_KERNEL);
	if (!applet->chunk)
		goto err_free_applet;
	memcpy(applet->chunk, chunk, chunk_len);
	applet->chunk_len = chunk_len;

	INIT_LIST_HEAD(&applet->shdicts);
	spin_lock_init(&applet->shdict_lock);
	atomic_set(&applet->shdict_count, 0);

	INIT_LIST_HEAD(&applet->kvnodes);
	spin_lock_init(&applet->kvnodes_lock);
	atomic_set(&applet->kvnodes_count, 0);

	err = -EEXIST;
	mutex_lock(&applets_mutex);
	list_for_each_entry(m, &lsm_applets, list) {
		if (strcmp(applet->name, m->name) == 0) {
			found = 1;
			break;
		}
	}
	if (!found) {
		for (i = 0; lsm_func_stats[i].name; i++) {
			if (__BITMAP_ISSET(i, &applet->hookfuncs))
				atomic_inc(&lsm_func_stats[i].nhooks);
		}

		WRITE_ONCE(applet->state, LAS_STATE_LIVE);
		list_add_tail_rcu(&applet->list, &lsm_applets);
	}
	mutex_unlock(&applets_mutex);

	if (found) {
		__log_err("applet <%s> registered already\n", applet->name);
		goto err_free_applet;
	}

	pr_info("applet <%s> registered with %d filters\n",
		applet->name, applet->nhooks);

	lua_state_free(&lvm);
	return 0;

err_free_applet:
	lua_lsm_applet_free(applet);
err_free_lua:
	lua_state_free(&lvm);

	return err;
}

static int lvm_remove_applet(lua_State *L, struct lua_lsm_applet *applet)
{
	int err = -ENOENT;
	/* registry._APPLETS[modname] = nil */
	lua_getfield(L, LUA_REGISTRYINDEX, "_APPLETS");
	if (lua_istable(L, -1)) {
		lua_pushstring(L, applet->name);
		lua_rawget(L, -2);
		if (lua_istable(L, -1)) {
			lua_pop(L, 1);

			lua_pushstring(L, applet->name);
			lua_pushnil(L);
			lua_rawset(L, -3);

			/* performs a full garbage-collection cycle. */
			lua_gc(L, LUA_GCCOLLECT, 0);
			err = 0;
		} else {
			lua_pop(L, 1);
		}
	}
	lua_pop(L, 1);
	return err;
}

static int task_remove_applet(struct task_struct *task, void *arg)
{
	struct lua_lsm_applet *applet = arg;
	lua_State *L;
	int err;

	if (task_curr(task) && task != current)
		return -EBUSY;

	L = lvm_get_from_task(task, true);
	if (!L)
		return -EAGAIN;

	err = lvm_remove_applet(L, applet);
	lvm_put_to_task(task, L);
	return err;
}

static int tasks_lvm_remove_applet(struct lua_lsm_applet *applet, int *nbusy)
{
	struct task_struct *g, *task;
	int count = 0;
	int err;

	*nbusy = 0;
	/* remove loaded applet from every Lua VM */
	read_lock(&tasklist_lock);
	for_each_process_thread(g, task) {
		if (task == current)
			err = task_remove_applet(task, applet);
		else
			err = task_call_func(task, task_remove_applet, applet);

		if (!err) {
			count++;
			__log_info("<%s>: err = [ OK ] \t<%s>: %d-%d\n", applet->name,
				   task->comm, task_tgid_nr(task), task_pid_nr(task));
		} else if (err == -EBUSY || err == -EAGAIN) {
			*nbusy += 1;
			__log_info("<%s>: err = %s \t<%s>: %d-%d\n",
				   applet->name, err == -EBUSY ? "EBUSY" : "EAGAIN",
				   task->comm, task_tgid_nr(task), task_pid_nr(task));
		} else {
			__log_info_ratelimited("<%s>: err = %s \t<%s>: %d-%d\n",
					       applet->name,
					       err == -ENOENT ? "[ENOENT]" : "unknown",
					       task->comm, task_tgid_nr(task), task_pid_nr(task));
		}
	}
	read_unlock(&tasklist_lock);
	return count;
}

/*
 * Due to the limitations of schedule_on_each_cpu(), global variables
 * are used to pass parameters to the callback function.
 */
static struct lua_lsm_applet *work_ctx_remove_applet;
static atomic_t work_ctx_remove_count;

static void softirq_lvm_remove_applet(struct work_struct *work)
{
	struct lua_lsm_applet *applet = work_ctx_remove_applet;
	int cpu = smp_processor_id();
	int err;

	WARN_ON(!work_ctx_remove_applet);
	/*
	 * Disable softirq to prevent triggered softirq or RCU from
	 * changing the Lua VM environment.
	 */
	local_bh_disable();
	err = lvm_remove_applet(per_cpu(irq_lvms, cpu)->L, applet);
	if (!err) {
		atomic_inc(&work_ctx_remove_count);
		__log_info("<%s>: err = [ OK ] \t<softirq-%d>, count = %d\n",
			   applet->name, cpu, atomic_read(&work_ctx_remove_count));
	}
	local_bh_enable();
}

int applet_unregister(const char *name)
{
	struct lua_lsm_applet *applet;
	struct applet_shdict *shdict, *tmp;
	int count = 0, nloaded, nbusy;
	unsigned int cpu;
	int found = 0;
	int err;
	int i;

	mutex_lock(&applets_mutex);
	list_for_each_entry(applet, &lsm_applets, list) {
		if (strcmp(applet->name, name) == 0) {
			found = 1;
			break;
		}
	}
	if (found && READ_ONCE(applet->state) == LAS_STATE_LIVE) {
		WRITE_ONCE(applet->state, LAS_STATE_GOING);

		for (i = 0; lsm_func_stats[i].name; i++) {
			if (__BITMAP_ISSET(i, &applet->hookfuncs))
				atomic_dec(&lsm_func_stats[i].nhooks);
		}
	}

	if (!found) {
		mutex_unlock(&applets_mutex);
		return -ENOENT;
	}

	pr_info("Prepare to unregister applet <%s> ...\n", name);

	synchronize_srcu(&applets_ss);

	nloaded = atomic_read(&applet->nloaded);
	/* remove loaded applet from every Lua VM */
	if (nloaded > 0) {
		count += tasks_lvm_remove_applet(applet, &nbusy);

		__log_info("Unregister applet <%s> from task, freed = %d/%d, nbusy = %d\n",
			   name, count, nloaded, nbusy);
	}

	/*
	 * At this time, LuaVM may still be released asynchronously,
	 * so the nloaded will be updated in the air.
	 */
	nloaded = atomic_read(&applet->nloaded);
	if (count < nloaded) {
		/*
		 * Since global variables are used, locking ensures that only
		 * one instance of the softirq LuaVM offload is executed.
		 */
		work_ctx_remove_applet = applet;
		atomic_set(&work_ctx_remove_count, 0);

		err = schedule_on_each_cpu(softirq_lvm_remove_applet);
		WARN_ON(err);
		count += atomic_read(&work_ctx_remove_count);

		__log_info("Unregister applet <%s> from pcpu, freed = %d/%d\n",
			   name, count, nloaded);
	}

	nloaded = atomic_read(&applet->nloaded);
	if (count < nloaded) {
		/* ditto for the idle 'swapper' tasks */
		cpus_read_lock();
		for_each_possible_cpu(cpu) {
			/* TODO: remove 'swapper' tasks Lua VM */
			err = task_call_func(idle_task(cpu), task_remove_applet, applet);
			if (!err)
				count++;
		}
		cpus_read_unlock();

		__log_info("Unregister applet <%s> from swapper, freed = %d/%d\n",
			   name, count, atomic_read(&applet->nloaded));
	}

	nloaded = atomic_read(&applet->nloaded);
	if (count < nloaded && nbusy > 0) {
		for (i = 1; i <= 5; i++) {
			count += tasks_lvm_remove_applet(applet, &nbusy);
			WARN_ON(count > nloaded);

			__log_info("Unregister applet <%s> from task, freed = %d/%d, nbusy = %d, loop = %d\n",
				name, count, nloaded, nbusy, i);

			nloaded = atomic_read(&applet->nloaded);
			if (count == nloaded || nbusy == 0)
				break;

			msleep(500 * i);

			nloaded = atomic_read(&applet->nloaded);
			if (count == nloaded)
				break;
		}
	}

	if (atomic_sub_return(count, &applet->nloaded) == 0) {
		/*
		 * shdict and kvcache MUST be freed last, as GC objects may
		 * still call it.
		 */
		list_for_each_entry_safe(shdict, tmp, &applet->shdicts, list) {
			list_del(&shdict->list);
			kvcache_dict_free(&shdict->dict);
			kfree(shdict);
			atomic_dec(&applet->shdict_count);
		}

		kvcache_applet_nodes_gc(applet);

		list_del_rcu(&applet->list);
		synchronize_srcu(&applets_ss);
		lua_lsm_applet_free(applet);
		err = 0;
	} else {
		WRITE_ONCE(applet->state, LAS_STATE_ZOMBIE);
		err = -EBUSY;
	}
	mutex_unlock(&applets_mutex);

	pr_info("Unregistered applet <%s> from %d/%d Lua VMs, vm_nusage = %d\n",
		name, count, nloaded, atomic_read(&vm_nusage));

	return err;
}

int appletinfo_show(struct seq_file *m, void *v)
{
	struct lua_lsm_applet *applet;
	int idx;

	seq_printf(m, "applets for lua-lsm\n");
	seq_printf(m, "%-20s %-10s %6s %4s %5s %6s %6s %-34s\n",
		   "name", "license", "size", "nlsm",
		   "nload", "shdict", "kvnode", "author");
	seq_printf(m, "%s\n", TABLINE);

	idx = srcu_read_lock(&applets_ss);
	list_for_each_entry_srcu(applet, &lsm_applets, list,
				 srcu_read_lock_held(&applets_ss)) {
		seq_printf(m, "%-20s %-10s %6zu %4d %5d %6d %6d %-34s\n",
			   applet->name, applet->license, applet->chunk_len,
			   applet->nhooks, atomic_read(&applet->nloaded),
			   atomic_read(&applet->shdict_count),
			   atomic_read(&applet->kvnodes_count), applet->author);
	}
	srcu_read_unlock(&applets_ss, idx);
	return 0;
}

/*********************************** main ***********************************/

int task_blob_init(struct task_struct *task)
{
	struct lua_lsm_task *llt = lua_lsm_task(task);
	struct lvm_state *lvm = &llt->lvm;

	refcount_init(&lvm->refcount, 0);
	return 0;
}

void task_blob_free(struct task_struct *task)
{
	struct lua_lsm_task *llt = lua_lsm_task(task);
	struct lvm_state *lvm = &llt->lvm;

	if (lvm->L) {
		lua_applets_free(task, lvm->L);
		lua_state_free(lvm);
	}
}

static bool lsm_func_hook_skipped(unsigned int nr)
{
	switch (nr) {
	case __LL_NR_getprocattr:
	case __LL_NR_setprocattr:
	case __LL_NR_lsmprop_to_secctx:
#ifdef CONFIG_SECURITY_NETWORK_XFRM
	case __LL_NR_xfrm_state_pol_flow_match:
#endif
#ifdef CONFIG_KEY_NOTIFICATIONS
	case __LL_NR_watch_key:
#endif
#ifdef CONFIG_KEYS
	case __LL_NR_key_alloc:
	case __LL_NR_key_permission:
	case __LL_NR_key_getsecurity:
#endif
#ifdef CONFIG_PERF_EVENTS
	case __LL_NR_perf_event_open:
	case __LL_NR_perf_event_alloc:
	case __LL_NR_perf_event_read:
	case __LL_NR_perf_event_write:
#endif
#ifdef CONFIG_SECURITY_NETWORK
	case __LL_NR_tun_dev_alloc_security:
	case __LL_NR_tun_dev_create:
	case __LL_NR_tun_dev_attach_queue:
	case __LL_NR_tun_dev_attach:
	case __LL_NR_tun_dev_open:
#endif
#ifdef CONFIG_SECURITY_INFINIBAND
	case __LL_NR_ib_pkey_access:
	case __LL_NR_ib_endport_manage_subnet:
	case __LL_NR_ib_alloc_security:
#endif
		return true;
	default:
		return false;
	}
}

/*
 * TODO: Currently, the key, perf_event, tun_dev, and ib objects do not
 * have corresponding free LSM callback functions, which prevents object
 * properties from being released. Therefore, setting properties for these
 * four objects is not supported at this time, as this requires support at
 * the security subsystem architecture.
 */
struct lsm_blob_sizes lua_lsm_blob_sizes __ro_after_init = {
	.lbs_task = sizeof(struct lua_lsm_task),
	.lbs_cred = sizeof(struct lua_lsm_object),
	.lbs_file = sizeof(struct lua_lsm_object),
	.lbs_backing_file = sizeof(struct lua_lsm_object),
	.lbs_ib = 0,
	.lbs_inode = sizeof(struct lua_lsm_object),
	.lbs_sock = sizeof(struct lua_lsm_object),
	.lbs_superblock = sizeof(struct lua_lsm_object),
	.lbs_ipc = sizeof(struct lua_lsm_object),
	.lbs_key = 0,
	.lbs_msg_msg = sizeof(struct lua_lsm_object),
	.lbs_perf_event = 0,
	/* TODO: number of xattr slots in new_xattrs array */
	.lbs_xattr_count = 10,
	.lbs_tun_dev = 0,
	.lbs_bdev = sizeof(struct lua_lsm_object),
};

static struct security_hook_list lua_lsm_hooks[] __ro_after_init = {
	#define LSM_HOOK(RET, DEFAULT, NAME, ...)			\
		LSM_HOOK_INIT(NAME, lua_lsm_ ## NAME),

	#include <linux/lsm_hook_defs.h>
	#undef LSM_HOOK
};

int lua_lsm_enabled __ro_after_init = 1;

static const struct lsm_id lua_lsmid = {
	.name = "lua",
	.id = LSM_ID_LUA,
};

static int __init lua_lsm_init(void)
{
	struct lvm_state *lvm;
	int cpu;
	int err;
	int i;

	err = task_blob_init(current);
	if (err)
		return err;

	for_each_possible_cpu(cpu) {
		lvm = kzalloc(sizeof(struct lvm_state), GFP_KERNEL);
		if (!lvm)
			return -ENOMEM;

		err = lua_state_alloc(lvm);
		if (err)
			return err;

		per_cpu(irq_lvms, cpu) = lvm;
	}

	/* Register only the hooks that Lua-LSM exposes to applets. */
	for (i = 0; i < ARRAY_SIZE(lua_lsm_hooks); i++) {
		BUG_ON(i >= __LL_NR_MAX);

		if (lsm_func_hook_skipped(i)) {
			lsm_func_stats[i].hook_skip = true;
			continue;
		}
		security_add_hooks(&lua_lsm_hooks[i], 1, &lua_lsmid);
	}

	/* Report that Lua-LSM successfully initialized */
	lua_lsm_initialized = 1;

	pr_info("Lua based LSM initialized\n");
	return 0;
}

DEFINE_LSM(lua) = {
	.id = &lua_lsmid,
	.enabled = &lua_lsm_enabled,
	.blobs = &lua_lsm_blob_sizes,
	.init = lua_lsm_init,
	.initcall_fs = lua_lsm_securityfs_init,
};
