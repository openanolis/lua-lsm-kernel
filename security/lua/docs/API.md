# API

## Module format

A module is a Lua chunk that returns a table with metadata and hook functions.

Required fields:
- `name` (string)
- `author` (string)
- `description` (string)
- `license` (string)
- `version` (number)

Hook functions are keyed by the supported LSM hook name (e.g. `file_open`).
Use `kernel.lsm_funcs()` to enumerate the supported set. Lua-LSM does not
expose unsupported hooks through its module APIs or observability output;
the current unsupported set includes `getprocattr`, `setprocattr`, and
`lsmprop_to_secctx`.

Example:

```lua
local errno = require("errno")

return {
  name = "demo",
  author = "example",
  description = "Example module",
  license = "GPL-2.0",
  version = 1,

  file_open = function(file, cred)
    local path = file:path()
    if path and path:match("^/etc/shadow$") then
      return false, errno.EPERM
    end
    return true
  end,
}
```

## Hook return values (int-return hooks)

- `nil` or no return: default value
- `true`: allow (0)
- `false`: deny (-EPERM)
- `false, errno`: deny (-errno)
- `nil, errno`: deny (-errno)

Use `require("errno")` to access errno constants.

## Listing hook names

From Lua:

```lua
local kernel = require("kernel")
local hooks = kernel.lsm_funcs()
```

From userspace (if stats enabled):

```
cat /sys/kernel/security/lua/lsm_funcs
```

Both interfaces list only hooks that Lua-LSM actually supports and registers.

## Built-in libraries

Lua-LSM preloads these libraries (use `require()`):

- `kernel`: task, cred, printk, time, and helper utilities
- `fs`: file/dentry/inode/path helpers
- `net`: socket and address helpers
- `errno`: errno constants + `errname()`
- `capability`: kernel capability helpers
- `signal`: signal helpers

## Common object methods (examples)

Task (`task`):
- `task:pids()` -> pid, tgid
- `task:starttime()` -> start time in clock ticks, or nil, error (read-only)
- `task:comm()` -> comm string
- `task:cred()` -> cred object

File (`file`):
- `file:path()` -> path string or nil, err
- `file:inode()` -> inode object

Fileattr (`attr`):

- `attr:flags()` -> table or boolean checks of file flags
- `attr:xflags()` -> table or boolean checks of extended flags
- `attr:projid()` -> project ID

Passed to `inode_file_setattr(dentry, attr)`; read-only and valid only
within the callback. `inode_file_getattr(dentry, nil)` checks attribute reads.

Inode (`inode`):
- `inode:ino()` -> inode number
- `inode:mode()` -> table or boolean checks
- `inode:ids()` -> uid, gid
- `inode:flags()` -> table or boolean checks of current inode flags

Dentry (`dentry`):
- `dentry:path([raw])` -> filesystem-relative path string or nil, err

Path (`path`):
- `path:path([entry])` -> mount-aware path string as seen by the caller (for `path`, or for `entry` under `path`'s mount), or nil, err for unreachable or unlinked targets
- `path:vfsmount()` -> vfsmount object
- `path:dentry()` -> dentry object

For a full list, see the method tables in `lua_kernel.c` and `lua_fs.c`.
