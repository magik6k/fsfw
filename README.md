# fsfw — Filesystem Firewall

Minimal, rootless, daemon-less sandbox for running agentic tools with the
filesystem read-only except an allowlist of writable paths.

```
cd ~/src/myproject
fsfw --agentic            # drops you into $SHELL inside the sandbox
fsfw --agentic -- claude  # or run a command directly
fsfw --rw ~/somewhere ... # extend the allowlist
fsfw --bind ~/.ssh=/some/fake/ssh ...   # mount SRC over DEST, writable
```

`--bind DEST=SRC` (repeatable) mounts SRC at DEST inside the sandbox. If DEST
exists on the host, its content is simply hidden under the mount (same
mechanism as the profile's own binds — no overlayfs needed). If DEST is
missing, fsfw creates it on the host before sealing the filesystem (dir or
empty file to match SRC), which persists after exit; if the host location
isn't writable by you (e.g. `/opt/x`), fsfw errors — create the mountpoint
once as root, or wait for the overlay-based variant (future work).

## How it works

No daemon, no setuid, no config files. Each invocation:

1. **Stage 1** re-executes itself with `clone(CLONE_NEWUSER|CLONE_NEWNS)`,
   mapping your uid/gid to itself (single self-mapping — the only mapping an
   unprivileged process may write). You stay "you" inside: same uid, same file
   ownership, same env vars. `CAP_SYS_ADMIN` is carried across the exec as an
   *ambient* capability so stage 2 can do mount surgery despite being non-root
   in the namespace.
2. **Stage 2**, inside the namespace:
   - marks the mount tree `MS_PRIVATE` (nothing propagates to the host),
   - detaches recursive rw clones of the allowlist via
     `open_tree(OPEN_TREE_CLONE|AT_RECURSIVE)`,
   - flips **every mount read-only** with
     `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` — a per-mount flag, the
     superblocks (and the host) are untouched,
   - re-attaches the writable clones with `move_mount`,
   - clears `RDONLY` on `/proc` (its own mount, and permission bits already
     protect it) so tools that poke `/proc/self/*` keep working,
   - **drops the ambient capability** and execs your command.

The namespace lives exactly as long as the command; run fsfw independently in
as many terminals as you like.

Why the sandboxed process can't undo it: after the cap drop it has no
capabilities in the owning user namespace, unprivileged `mount` is refused,
and if it unshares a *nested* user namespace the inherited read-only flags
become kernel-locked (`MNT_LOCK_READONLY`) there.

## The `--agentic` profile (default)

Writable: current directory, `$XDG_CONFIG_HOME` (`~/.config`),
`$XDG_CACHE_HOME` (`~/.cache`, build/tool caches), `~/.local` (XDG data/state),
`~/.claude`, `/tmp`, `/dev/shm`, and shell history (`$HISTFILE`, `~/.histfile`,
`~/.zsh_history`, `~/.zhistory`, `~/.bash_history`, `~/.sh_history`,
`~/.history`, `~/.histdb` — bound individually, and only if they already
exist, since the rest of `$HOME` stays read-only). Plus `/proc`, and device
nodes (writes to char devices like `/dev/null`/ptys are legal on read-only
mounts, so terminals just work).

## Requirements

- Linux ≥ 5.12 (`mount_setattr`), unprivileged user namespaces enabled.
- Go ≥ 1.21 to build: `go build`.

## Known limitations

- **Files not owned by exactly your uid:gid appear as `nobody` (65534).**
  A rootless user namespace can only map your own uid/gid; the kernel
  displays every other id — root, other users, container/subuid-shifted
  owners, and non-primary groups in the group column — as the overflow id.
  Display-only: permission checks still use the real host ids, so nothing
  changes about what you can access. Unfixable without privilege (same in
  rootless podman). Side effects: setuid binaries like `sudo` are no-ops
  inside (arguably a feature), and zsh's compaudit may complain about
  "insecure" completion dirs — if so, use `compinit -u` inside the sandbox.
- **zsh history locking**: zsh's default lock is a `$HISTFILE.LOCK` file
  created next to the histfile — in the read-only `$HOME` — so it warns
  `locking failed ... read-only file system` (and then proceeds anyway).
  Add `setopt HIST_FCNTL_LOCK` early in `~/.zshrc` (before history/histdb
  setup): it locks the histfile fd directly, which works through the bind
  and is generally the better locking mechanism anyway.

- **Not a full security boundary** — it's a guardrail against accidents, not
  a malicious-code jail. In particular pid/net/ipc namespaces are shared:
  a process inside can still see host processes, and can write through
  `/proc/<host-pid>/cwd`-style magic links of your other same-uid processes,
  and has full network access.
- Sockets/services in paths not on the allowlist (e.g. `/run/user/$UID`) can
  be *connected to* but new ones can't be created there; add `--rw` if needed.
- Writes to already-open rw fds inherited from outside are unaffected (none
  are, normally).

## Future work

- `--agentic-fakeroot`: unshare pid (+ fresh `/proc`) and map to root over an
  extracted base image (e.g. ubuntu rootfs) for a fuller fakeroot container.
- `--join <pid>`: enter an existing fsfw namespace from another terminal
  (`setns` on `/proc/<pid>/ns/{user,mnt}`) instead of creating a sibling one.
