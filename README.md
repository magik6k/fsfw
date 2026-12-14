# fsfw — Filesystem Firewall

Rootless sandbox for running agentic tools. The command sees the system and the
directory you started it in; anything else on the machine it has to ask you for.

```
cd ~/src/myproject
fsfw                      # $SHELL in the sandbox (--agentic is the default)
fsfw -- claude            # or a command directly
fsfw approve              # in another terminal: answer what the sandboxes ask
```

No root, no setuid helper, no daemon: each `fsfw` is one supervisor process that
lives exactly as long as the command it runs.

## Profiles

### `--agentic` (default)

| | |
|---|---|
| Read-only | system directories: `/usr`, `/etc`, `/opt`, `/var`, `/bin`, `/lib`, … |
| Writable | the current directory, `$XDG_CONFIG_HOME`, `$XDG_CACHE_HOME`, `~/.local`, `~/.claude` and `~/.claude.json`, shell history files |
| Readable | shell startup files (`~/.zshrc`, `~/.bashrc`, …), `~/.gitconfig`, `~/.gitignore`, `~/.Xauthority`, and the directories on `$PATH` |
| Private | `/tmp`, `/run` (with a fresh `$XDG_RUNTIME_DIR`), `/dev/shm`, the process list |
| Hidden until approved | everything else: the rest of `$HOME`, `/data`, `/mnt`, `/srv`, other users, … |
| ssh | private keys never enter the sandbox; each use is approved per host (below) |

A hidden file does not show up in directory listings, so `ls`, `find` and `grep -r`
ask nothing. When the command opens one by name, the call blocks and you are asked:

```
── ~/src/myproject [fsfw 41234] ──
`cat /home/me/notes/todo.md` (pid 57) wants to READ ~/notes/ (whole directory)
[o]nce [d]ay [a]lways [e]nter-only [n]o [N]ever >
```

- **once** — for the next minute, this session only
- **day** / **always** — remembered for every session, in `~/.config/fsfw/policy.json`
- **enter-only** — let it into the directory, but ask again for each entry inside
- **no** — refuse now; **Never** — refuse and remember

Reading and writing are separate questions. When the path is nested, parent
directories are offered as wider scopes (`a2` = always, scope 2), so one answer can
cover a whole toolchain; the home directory itself is never offered. A path that
does not exist is simply "No such file", with no question.

`--rw PATH` and `--ro PATH` allow a path up front; `--bind DEST=SRC` mounts one
directory over another. To hand the sandbox a single socket from your session,
allow just that socket, e.g. `--rw $XDG_RUNTIME_DIR/bus`.

### `--readonly`

The whole host filesystem stays visible but read-only, except the writable
directories above plus `/tmp` and `/dev/shm`. No FUSE, no questions, no ssh
handling — a guard against accidental writes, nothing more.

## Answering

Questions wait up to 90 seconds for an answer, then count as "no". There are
three places to give one:

- **Right in the sandbox's terminal** (the default when it has one). The question
  pops up in a framed box over whatever the command is showing:

  ```
  ╔═ fsfw: permission request ════════════════════════════════════════════╗
  ║ `cat /home/me/notes/deep/todo.md` (pid 12) wants to READ ~/notes/     ║
  ║ (whole directory)                                                     ║
  ║                                                                       ║
  ║ [o]nce [d]ay [a]lways [e]nter-only [n]o [N]ever                       ║
  ╚════════════════════════════════════════════════════ Ctrl-\ to answer ═╝
  ```

  The box takes only the rows it needs, so what led up to the question stays in
  view: it goes right below the cursor when there is room, else at the top,
  over the oldest output. What it covered is put back when it closes.

  The popup never takes the keyboard by itself. Typing keeps going to the
  command until you press **`Ctrl-\`**; then one key answers (with several
  scopes, a digit picks the scope first), `Ctrl-C` means no, and `Esc` hands
  the keyboard back. The frame shows who has the keyboard: yellow while the
  popup is waiting, green once it has it. If you type anything else while it
  is waiting, the `Ctrl-\ to answer` hint blinks red. `--no-popup` turns the
  popup off.
- **`fsfw approve`** in any other terminal shows the pending questions of every
  running sandbox, one at a time. Works alongside the popup; first answer wins.
- **`FSFW_PROMPT_CMD`** — a menu command instead of the popup: it gets the
  choices on stdin, one per line with "deny" first, and prints the chosen line.
  The question is in `$FSFW_PROMPT`. Works with dmenu, rofi, fuzzel, an fzf
  popup: `FSFW_PROMPT_CMD='dmenu -l 12 -p "$FSFW_PROMPT"'`. Closing the menu
  means no.

For the popup, fsfw runs the command on a pty of its own and relays everything
in between, the way `script` or `tmux` do, keeping a model of what the command
has drawn. That model is what lets it repaint the cells under the box.

It only knows what it saw being drawn. For rows that still show output from
before the session, or from before the window last changed size, the box
cannot be put over them and taken away again; the question then gets the
whole screen to itself (the terminal's alternate screen) until it is answered.
A long session rarely sees this: every screenful of output makes the whole
screen known again. Images under the box (sixel, kitty graphics) are not
restored, and clickable links in the cells under it become plain text.

While a question is up the command's output is held back, so the screen
behind the box is frozen until you answer.

Standing answers are plain JSON in `~/.config/fsfw/policy.json`; edit or delete
entries to revoke them. That directory is empty and read-only inside every
sandbox, and the approval socket only accepts peers outside one.

## ssh

The sandbox gets a copy of `~/.ssh` without the private keys (config,
`known_hosts`, public keys), and an agent socket that leads to fsfw. The keys
themselves — files in `~/.ssh`, and whatever your own `ssh-agent` holds — stay
with the supervisor, which signs only what you approve:

```
ssh: use key id_ed25519 to log in as git@github.com
  host key ssh-ed25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
  user key SHA256:…
[o]nce [d]ay [a]lways [n]o [N]ever >
```

The host in that question is not what the sandbox claims. OpenSSH (8.9+) tells
the agent which server a session belongs to, with the server's own signature as
proof, and the signature fsfw hands back is only valid for that session. The
name is looked up from the host key in *your* `known_hosts`; a host that is not
in it is shown as unknown. Rules are stored per (host key, user key).
`ssh-keygen -Y sign` (git commit signing) is asked about as its own kind of use.

Passphrase-protected key files are not loaded; put them in an `ssh-agent` and
fsfw will proxy it. `IdentityAgent` in your ssh config would bypass the proxy
socket and simply fail inside.

The same mechanism fixes the plain "ssh doesn't work in a user namespace"
problem in both profiles: root-owned files under `/etc/ssh/ssh_config.d` look
like they belong to `nobody` in there, and ssh refuses them, so fsfw shows it
identical copies it owns.

## How it works

1. The supervisor starts a copy of itself in new user, mount, pid and ipc
   namespaces, with your uid mapped to itself (you stay you; no fake root).
2. That copy builds a new root on a tmpfs: system directories are read-only bind
   mounts, `/proc` is fresh, `/tmp` and `/run` are empty. The allowed directories
   are bind-mounted directly, at full speed.
3. Every other top-level directory is a bind of the **gate**: a FUSE passthrough
   of the host's `/`, mounted by the sandbox side but served by the supervisor
   outside. It checks each lookup, open, create, rename… against the policy and
   blocks on a question when the policy is silent.
4. `pivot_root`, drop every capability, and run the command under a small PID 1.
   When the command exits, the kernel kills whatever it left behind. If the
   supervisor dies, the sandbox dies with it.

The command cannot undo this: it holds no capabilities, and in any nested user
namespace it creates, the mounts it inherited are locked by the kernel.

## Requirements and build

Linux ≥ 5.12 with unprivileged user namespaces, and `/dev/fuse` for `--agentic`.

```
CGO_ENABLED=0 go build
```

## Tests

```
test/docker.sh
```

runs the suite in a throwaway container without network, as an unprivileged user,
with real `sshd` instances for the ssh part. The suite deletes files and attacks
the sandbox, and refuses to run anywhere else.

## Limits

- **Files not owned by exactly your uid:gid appear as `nobody`.** A rootless
  namespace can map only your own ids. Display only; access is unchanged.
- **The network is shared.** That includes abstract unix sockets and anything
  listening on localhost.
- **The X display is open to the sandbox.** `~/.Xauthority` is readable by
  default so that graphical programs and clipboard tools work. X11 does not
  separate its clients: a program that can use the display can also read what
  you type in other windows and type into them.
- **Whatever you allow can be used against you.** A writable `~/.config` means
  the command can change the configuration of tools you run outside. A socket
  you pass in is as powerful as the service behind it.
- The gate trusts the host side not to rearrange files under it mid-operation;
  it is a guard against the sandboxed command, not against other local processes.
- File locks taken through the gate are real locks on the host, but taken by the
  supervisor; two sandboxed processes still exclude each other, and host
  processes see them. SQLite databases shared with host processes are better
  given a directory with `--rw`.
- Unix sockets work only in directly mounted directories (the built-in ones,
  `--rw` on a directory, `--bind`), not through the gate.
- `--bind` to a destination that does not exist creates it, on the host.
