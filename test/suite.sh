#!/bin/sh
# fsfw test suite. Destructive by design: run it through test/docker.sh only.
if [ ! -f /.dockerenv ]; then
	echo "refusing to run outside the test container (use test/docker.sh)" >&2
	exit 1
fi

if [ "$(id -u)" = 0 ]; then
	adduser -D -s /bin/sh tester
	echo 'tester:tester' | chpasswd >/dev/null 2>&1 # unlock the account for sshd
	# A root-owned ssh config include: what ssh refuses inside a user namespace.
	mkdir -p /etc/ssh/ssh_config.d
	echo 'ServerAliveInterval 60' >/etc/ssh/ssh_config.d/10-test.conf
	grep -q '^Include' /etc/ssh/ssh_config || sed -i '1i Include /etc/ssh/ssh_config.d/*.conf' /etc/ssh/ssh_config
	exec su tester -c "sh /test/suite.sh inner"
fi

export HOME=/home/tester
H=$HOME
LOG=/tmp/prompts.log
export FSFW_TEST_LOG=$LOG FSFW_PROMPT_CMD="sh /test/hook.sh"
FAILS=0

pass() { echo "  ok    $1"; }
fail() {
	echo "  FAIL  $1"
	shift
	for l in "$@"; do echo "          $l"; done
	FAILS=$((FAILS + 1))
}
has() {
	case "$2" in *"$1"*) return 0 ;; esac
	return 1
}
want() { if has "$2" "$3"; then pass "$1"; else fail "$1" "wanted: $2" "got: $(echo "$3" | head -6)"; fi; }
wantnot() { if has "$2" "$3"; then fail "$1" "unwanted: $2" "got: $(echo "$3" | head -6)"; else pass "$1"; fi; }
is() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "wanted: $2" "got: $3"; fi; }
# same NAME A B: two screen captures must be identical
same() {
	if [ "$2" = "$3" ]; then
		pass "$1"
	else
		printf '%s\n' "$2" | cat -v >/tmp/same.a
		printf '%s\n' "$3" | cat -v >/tmp/same.b
		fail "$1" "$(diff /tmp/same.a /tmp/same.b | head -14)"
	fi
}
# box PICK fsfw-args...: run fsfw with the scripted human answering PICK
box() {
	pick=$1
	shift
	PICK="$pick" timeout 60 fsfw "$@" 2>/dev/null
}
reset() { : >$LOG; }
asked() { cat $LOG 2>/dev/null; }
nasked() { grep -c '^Q:' $LOG 2>/dev/null; }

mkdir -p $H/proj $H/docs/sub $H/work $H/album $H/tools/go/bin $H/tools/go/src $H/tools/go/pkg $H/.ssh
echo "top secret" >$H/secret.txt
echo "doc a" >$H/docs/a.txt
echo "doc b" >$H/docs/sub/b.txt
echo w1 >$H/work/w1.txt
echo p1 >$H/album/p1
echo x >$H/tools/go/src/x.go
echo y >$H/tools/go/pkg/y
echo approve-me >$H/selfapprove.txt
ssh-keygen -q -t ed25519 -N '' -C testkey -f $H/.ssh/id_ed25519
cd $H/proj

echo "== --readonly profile"
reset
out=$(box deny --readonly -- sh -c 'ssh -G example.com >/dev/null 2>&1 && echo ssh-config-ok; touch ~/x 2>&1; touch ./y && echo cwd-ok')
want "ssh accepts the root-owned system config" "ssh-config-ok" "$out"
want "home is read-only" "Read-only file system" "$out"
want "cwd is writable" "cwd-ok" "$out"

echo "== --agentic: what the sandbox sees"
reset
out=$(box deny -- sh -c 'echo "home=[$(ls -A ~ | tr "\n" " ")]"
	echo "pid1=$(cat /proc/1/comm) nproc=$(ls /proc | grep -c "^[0-9]")"
	touch /x 2>&1; touch /usr/x 2>&1
	echo "tmp=[$(ls -A /tmp | wc -l)]"
	cat ~/nope 2>&1
	grep CapEff /proc/self/status
	ssh -G example.com >/dev/null 2>&1 && echo ssh-config-ok
	echo "sock=$SSH_AUTH_SOCK"; exit 7')
is "exit status passes through" 7 $?
want "allowed directories are listed" "proj" "$out"
wantnot "secret.txt is not listed" "secret.txt" "$out"
wantnot "docs is not listed" "docs" "$out"
want "own process namespace, fsfw is pid 1" "pid1=fsfw" "$out"
want "root and /usr are read-only" "Read-only file system" "$out"
want "/tmp is private" "tmp=[0]" "$out"
want "a missing file is just missing" "No such file" "$out"
want "no capabilities left" "0000000000000000" "$out"
want "ssh accepts the system config" "ssh-config-ok" "$out"
want "ssh agent points at the proxy" "sock=/run/fsfw/agent.sock" "$out"
is "nothing was asked" 0 "$(nasked)"

echo "== --agentic: asking"
reset
out=$(box deny -- sh -c 'cat ~/secret.txt 2>&1')
want "deny: permission denied" "Permission denied" "$out"
want "the question names process and file" "wants to READ ~/secret.txt" "$(asked)"

reset
out=$(box "allow once" -- sh -c 'cat ~/secret.txt; cat ~/secret.txt; ls ~')
want "once: readable" "top secret" "$out"
want "once: now listed" "secret.txt" "$out"
is "once: asked a single time" 1 "$(nasked)"

reset
out=$(box "allow once: read" -- sh -c 'cat ~/secret.txt; (echo more >> ~/secret.txt) 2>&1')
want "writing asks separately" "wants to WRITE ~/secret.txt" "$(asked)"
want "unanswered write is refused" "Permission denied" "$out"
is "file untouched" "top secret" "$(cat $H/secret.txt)"

reset
out=$(box "allow once" -- sh -c 'echo more >> ~/secret.txt && echo appended; echo n > ~/created.txt && echo created')
want "approved append" "appended" "$out"
want "approved create" "created" "$out"
is "append landed on the real file" "more" "$(tail -1 $H/secret.txt)"

reset
out=$(box "always allow" -- sh -c 'cat ~/docs/a.txt ~/docs/sub/b.txt')
want "always: readable" "doc b" "$out"
want "a directory is asked for as a whole" "wants to READ ~/docs/ (whole directory)" "$(asked)"
want "always: written to policy.json" "$H/docs" "$(cat $H/.config/fsfw/policy.json)"
reset
out=$(box deny -- sh -c 'cat ~/docs/a.txt')
want "always: holds in the next session" "doc a" "$out"
is "always: without asking" 0 "$(nasked)"

reset
out=$(box "never allow" -- sh -c 'cat ~/work/w1.txt 2>&1')
reset
out=$(box "allow once" -- sh -c 'cat ~/work/w1.txt 2>&1')
want "never: refused in later sessions" "Permission denied" "$out"
is "never: without asking" 0 "$(nasked)"

reset
out=$(box "enter only" -- sh -c 'echo "ls=[$(ls ~/album)]"; cat ~/album/p1 2>&1')
want "enter-only: directory lists nothing" "ls=[]" "$out"
want "enter-only: each file asks on its own" "wants to READ ~/album/p1" "$(asked)"

reset
out=$(
	export PATH="$PATH:$H/tools/go/bin" EXACT=1
	box "always allow: read ~/tools/go/" -- sh -c 'cat ~/tools/go/src/x.go ~/tools/go/pkg/y'
)
want "wider scope: parent directories are offered" "scope 2: ~/tools/go/" "$(asked)"
is "wider scope: one answer covers siblings" "x y" "$(echo $out)"
is "wider scope: asked once" 1 "$(nasked)"

reset
out=$(box deny -- sh -c 'echo "{}" > ~/.claude.json.tmp.1 && mv ~/.claude.json.tmp.1 ~/.claude.json && echo rename-ok
	echo h >> ~/.histfile && ln ~/.histfile ~/.histfile.LOCK && rm ~/.histfile.LOCK && echo lock-ok' 2>&1)
want "tool state file can be replaced by rename" "rename-ok" "$out"
want "history file and its lock file work" "lock-ok" "$out"
is "built-in rules don't ask" 0 "$(nasked)"

echo '[user]' >$H/.gitconfig
echo x-cookie >$H/.Xauthority
reset
out=$(box deny -- sh -c 'cat ~/.gitconfig ~/.Xauthority')
want "git config and the X cookie are readable" "x-cookie" "$out"
is "...without asking" 0 "$(nasked)"
out=$(box deny -- sh -c '(echo x >> ~/.gitconfig) 2>&1')
want "...but changing them asks" "wants to WRITE ~/.gitconfig" "$(asked)"

# A file name that tries to take over the terminal showing the question.
export EVIL="$H/evil$(printf '\033[2Jname')"
echo e >"$EVIL"
reset
box deny -- sh -c 'cat "$EVIL"' >/dev/null 2>&1
want "control characters in a name are shown as ?" "evil?[2Jname" "$(asked)"
wantnot "...and never reach the terminal" "$(printf '\033')" "$(asked)"

echo "== --agentic: holding up"
out=$(box deny -- sh -c 'echo "n=$(ls -A ~/.config/fsfw | wc -l)"; (echo x > ~/.config/fsfw/policy.json) 2>&1; touch ~/.config/other && echo config-ok')
want "standing answers are hidden inside" "n=0" "$out"
want "...and cannot be written" "Read-only file system" "$out"
want "rest of ~/.config is writable" "config-ok" "$out"

out=$(box deny -- sh -c 'unshare -rm sh -c "umount $HOME/.ssh 2>/dev/null; echo umount-ssh=\$?; umount /home 2>/dev/null; echo umount-home=\$?
		mount -o remount,rw /usr 2>/dev/null; touch /usr/x 2>&1; ls $HOME/.ssh"; cat ~/.ssh/id_ed25519 2>&1')
wantnot "nested namespace cannot lift the ssh view" "umount-ssh=0" "$out"
wantnot "nested namespace cannot unmount the gate" "umount-home=0" "$out"
want "nested namespace cannot remount /usr" "Read-only file system" "$out"
wantnot "private key is not in the sandbox" "PRIVATE KEY" "$out"
want "private key is simply absent" "No such file" "$out"

fsfw -- sleep 4321 2>/dev/null &
sup=$!
sleep 2
is "sandboxed process is running" 1 "$(pgrep -f '^sleep 4321' | wc -l)"
kill -9 $sup
sleep 1
is "killing the supervisor takes the sandbox with it" 0 "$(pgrep -f '^sleep 4321' | wc -l)"

echo "== fsfw approve"
# A waits for an answer. B is a sandboxed process trying to give it.
(FSFW_PROMPT_CMD= timeout 40 fsfw -- cat $H/selfapprove.txt >/tmp/A.out 2>&1 &)
sleep 2
(
	sleep 2
	echo a
	sleep 3
) | timeout 8 fsfw --readonly -- fsfw approve >/tmp/B.out 2>&1
wantnot "a sandboxed approver is shown nothing" "wants to READ" "$(cat /tmp/B.out)"
wantnot "...and its answer changes nothing" "approve-me" "$(cat /tmp/A.out)"
(
	sleep 2
	echo o
	sleep 2
) | timeout 8 fsfw approve >/tmp/C.out 2>&1
want "a real approver sees the pending question" "wants to READ ~/selfapprove.txt" "$(cat /tmp/C.out)"
sleep 1
want "...and its answer lets the read through" "approve-me" "$(cat /tmp/A.out)"

echo "== ssh: keys per host"
S=/tmp/sshd
mkdir -p $S
cp $H/.ssh/id_ed25519.pub $S/authorized_keys
for n in 1 2 3; do
	ssh-keygen -q -t ed25519 -N '' -f $S/host$n
	cat >$S/cfg$n <<EOF
Port 222$n
ListenAddress 127.0.0.1
HostKey $S/host$n
AuthorizedKeysFile $S/authorized_keys
StrictModes no
PidFile $S/pid$n
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
	/usr/sbin/sshd -f $S/cfg$n -E $S/log$n
done
# hosts 1 and 2 are known to the user; host 3 is not
for n in 1 2; do echo "[127.0.0.1]:222$n $(cut -d' ' -f1,2 $S/host$n.pub)" >>$H/.ssh/known_hosts; done
sleep 1
SSH="ssh -o BatchMode=yes -o ConnectTimeout=5"
out=$($SSH -p 2221 127.0.0.1 echo direct-ok 2>&1)
want "(fixture) sshd accepts the key outside the sandbox" "direct-ok" "$out"

reset
out=$(box deny -- sh -c "ls ~/.ssh; $SSH -p 2221 127.0.0.1 echo in-ok 2>&1")
want "config and public key are visible" "id_ed25519.pub" "$out"
want "deny: login refused" "Permission denied" "$out"
want "the question names key, user and host" "ssh: use key id_ed25519 to log in as tester@[127.0.0.1]:2221" "$(asked)"

reset
out=$(box "allow once" -- sh -c "$SSH -p 2221 127.0.0.1 echo first-ok 2>&1; $SSH -p 2221 127.0.0.1 echo second-ok 2>&1")
want "once: login works" "first-ok" "$out"
is "once: every login asks" 2 "$(nasked)"

box "always allow" -- sh -c "$SSH -p 2221 127.0.0.1 true" >/dev/null 2>&1
reset
out=$(box deny -- sh -c "$SSH -p 2221 127.0.0.1 echo host1-ok 2>&1; $SSH -p 2222 127.0.0.1 echo host2-ok 2>&1")
want "always: host 1 works without asking" "host1-ok" "$out"
wantnot "the rule for host 1 does not open host 2" "host2-ok" "$out"
want "host 2 is asked about by name" "tester@[127.0.0.1]:2222" "$(asked)"
is "only host 2 was asked about" 1 "$(nasked)"

reset
out=$(box deny -- sh -c "$SSH -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2223 127.0.0.1 echo host3-ok 2>&1")
want "a host missing from known_hosts is flagged" "UNKNOWN host" "$(asked)"
wantnot "...and denied" "host3-ok" "$out"

reset
out=$(box "allow once" -- sh -c 'echo data > f && ssh-keygen -Y sign -f ~/.ssh/id_ed25519.pub -n git f 2>&1; ls')
want "signing (git-style) is asked about as such" '"git" signatures' "$(asked)"
want "...and works when approved" "f.sig" "$out"

# The same key, now held by the user's own ssh-agent instead of a file.
eval "$(ssh-agent -s)" >/dev/null
ssh-add -q $H/.ssh/id_ed25519
mv $H/.ssh/id_ed25519 /tmp/moved-key
reset
out=$(box "allow once" -- sh -c "$SSH -p 2222 127.0.0.1 echo agent-ok 2>&1")
want "keys held by the user's ssh-agent work the same way" "agent-ok" "$out"
want "...and are asked about the same way" "tester@[127.0.0.1]:2222" "$(asked)"
reset
out=$(box deny -- sh -c "$SSH -p 2222 127.0.0.1 echo agent-ok 2>&1")
wantnot "...including being refused" "agent-ok" "$out"
ssh-agent -k >/dev/null
unset SSH_AUTH_SOCK SSH_AGENT_PID

echo "== sockets and locks"
ssh-agent -a /tmp/passed.sock >/dev/null
SSH_AUTH_SOCK=/tmp/passed.sock ssh-add -q /tmp/moved-key
out=$(box deny --rw /tmp/passed.sock -- sh -c 'SSH_AUTH_SOCK=/tmp/passed.sock ssh-add -l 2>&1')
want "a single host socket can be passed in with --rw" "testkey" "$out"

echo l >$H/docs/lockme
(
	flock -x 9
	sleep 5
) 9>>$H/docs/lockme &
sleep 1
out=$(box deny -- sh -c 'flock -n ~/docs/lockme true && echo got-lock || echo lock-busy')
want "a lock held on the host is seen through the gate" "lock-busy" "$out"
wait
out=$(box deny -- sh -c 'flock -n ~/docs/lockme true && echo got-lock || echo lock-busy')
want "...and can be taken once it is free" "got-lock" "$out"

echo "== terminal"
out=$(script -qec "fsfw -- sh -c tty" /dev/null 2>&1)
want "commands get a real terminal" "/dev/pts/" "$out"

echo "== popup in the session's terminal"
# Without a menu command, questions are drawn in the sandbox's own terminal.
# script(1) provides that terminal; the subshell on its stdin is the typist.
# \034 is Ctrl-\, which gives the question the keyboard.
unset FSFW_PROMPT_CMD
ALT_ON=$(printf '\033[?1049h')
count() { printf '%s' "$2" | grep -oF -- "$1" | wc -l; }

echo popup-one >$H/popup1.txt
out=$( (
	sleep 3
	printf '\034o'
	sleep 2
) | script -qec "fsfw -- cat $H/popup1.txt" /dev/null 2>&1)
want "the question appears in the terminal" "wants to READ ~/popup1.txt" "$out"
is "...on the alternate screen, so the normal one comes back intact" 1 "$(count "$ALT_ON" "$out")"
want "Ctrl-\\ and a key answer it" "popup-one" "$out"

echo popup-two >$H/popup2.txt
out=$( (
	sleep 3
	printf o # typing, with pauses, while the question is up
	sleep 1
	printf a
	sleep 1
	printf 'nd so on'
	sleep 1
	printf '\034\033' # take the keyboard, and give it back
	sleep 1
	printf '!\r'
	sleep 1
	printf '\034n'
	sleep 2
) | script -qec "fsfw -- sh -c 'cat $H/popup2.txt; read l; echo typed=[\$l]'" /dev/null 2>&1)
wantnot "typing does not answer a question" "popup-two" "$out"
want "...it goes to the command, also after Esc" "typed=[oand so on!]" "$out"
want "...until Ctrl-\\ and a key do" "Permission denied" "$out"

echo popup-three >$H/popup3.txt
cat >$H/proj/fullscreen.sh <<'EOF'
trap 'echo got-winch' WINCH
printf '\033[?1049h'
cat ~/popup3.txt
sleep 1
printf '\033[?1049l'
EOF
out=$( (
	sleep 3
	printf '\034o'
	sleep 3
) | script -qec "stty rows 30 cols 90; fsfw -- sh ./fullscreen.sh" /dev/null 2>&1)
want "over a full-screen program: answered" "popup-three" "$out"
is "...drawn on top, without switching screens under it" 1 "$(count "$ALT_ON" "$out")"
want "...and the program is told to repaint" "got-winch" "$out"

mkdir -p $H/kit/v1/bin $H/kit/v1/src
echo kit-a >$H/kit/v1/src/a
echo kit-b >$H/kit/v1/b
out=$( (
	sleep 3
	printf '\0342'
	sleep 1
	printf o
	sleep 2
) | PATH="$PATH:$H/kit/v1/bin" script -qec "fsfw -- sh -c 'cat $H/kit/v1/src/a $H/kit/v1/b'" /dev/null 2>&1)
want "a digit picks a wider scope" "> scope 2: ~/kit/v1/" "$out"
want "...and the answer then covers it" "kit-b" "$out"

out=$(script -qec "stty rows 30 cols 90; fsfw -- sh -c 'stty size; exit 5'; echo rc=\$?; stty -a" /dev/null 2>&1)
want "window size reaches the command" "30 90" "$out"
want "exit status passes through" "rc=5" "$out"
wantnot "terminal settings are restored afterwards" "-icanon" "$out"

out=$(script -qec "fsfw --no-popup -- sh -c tty" /dev/null 2>&1)
want "--no-popup leaves the terminal alone" "/dev/pts/" "$out"

echo "== popup over part of the screen"
# The tests above ran in a terminal that says nothing about itself, so the
# question took the whole screen. These run inside tmux: a real terminal,
# whose idea of what is on screen can be captured and compared.
export LANG=C.UTF-8
TM="tmux -u -f /dev/null -L fsfw"
cap() { $TM capture-pane -p -t "$@"; }
keys() { $TM send-keys -t "$@"; }
# around PANE: capture before the question (A), with it up (B), and after it
# was answered (C). The command is quiet.sh, or something shaped like it.
around() {
	sleep 1
	A=$(cap $1 -e)
	sleep 2.2
	B=$(cap $1)
	keys $1 'C-\' o
	sleep 1
	C=$(cap $1 -e)
}
cat >$H/proj/fill.sh <<'END'
i=1
while [ $i -le 30 ]; do
	printf '\033[3%dmline %d \033[1;4mbold\033[0m 世界 e\314\201 \033[48;5;%dm bg \033[0m tail\n' $((i % 7 + 1)) $i $((i + 20))
	i=$((i + 1))
done
END
cat >$H/proj/quiet.sh <<'END'
# Reads a file and prints nothing, with time to look before and after.
sleep 2
cat "$1" >/dev/null
sleep 3
END
cat >$H/proj/full.sh <<'END'
trap 'echo repainted >>winch.log' WINCH
printf '\033[?1049h\033[H\033[2J'
i=1
while [ $i -le 20 ]; do
	printf '\033[%d;1H\033[4%dm row %d of a full-screen program \033[0m' $i $((i % 6 + 1)) $i
	i=$((i + 1))
done
sleep 2
cat "$1" >/dev/null
sleep 3
printf '\033[?1049l'
END
for n in 1 2 3 4 5; do echo over-$n >$H/over$n.txt; done

$TM new-session -d -x 78 -y 22 -s a
keys a 'fsfw -- sh' Enter
sleep 3
keys a 'sh fill.sh; sh quiet.sh ~/over1.txt' Enter
around a
want "the question is in a frame" "╔═ fsfw: permission request" "$B"
want "...asking what it should" "wants to READ ~/over1.txt" "$B"
want "...and saying how to answer" "Ctrl-\\ to answer" "$B"
want "...with the rest of the screen still in view" "line 30 bold" "$B"
same "...and what it covered is put back exactly" "$A" "$C"
sleep 2.5

keys a 'sh full.sh ~/over2.txt' Enter
around a
want "over a full-screen program: a frame" "╔═ fsfw: permission request" "$B"
want "...with the program still in view" "row 20 of a full-screen program" "$B"
same "...and its screen put back exactly" "$A" "$C"
sleep 2.5
wantnot "...without making it repaint" "repainted" "$(cat $H/proj/winch.log 2>/dev/null)"

$TM resize-window -t a -x 70 -y 18
sleep 1.5
keys a 'sh fill.sh; sh quiet.sh ~/over4.txt' Enter
around a
want "after the window changed size: still over the output" "line 30 bold" "$B"
same "...and put back exactly" "$A" "$C"
sleep 2.5

# The frame's colour says who has the keyboard. (Last test in this pane: the
# stray key stays behind in it.)
bg() { printf '\033[4%dm' $1; } # 1 red, 2 green, 3 yellow
keys a 'sh quiet.sh ~/over5.txt' Enter
sleep 3.2
E=$(cap a -e)
want "a waiting question has a yellow frame" "$(bg 3)" "$E"
wantnot "...and nothing red about it" "$(bg 1)" "$E"
keys a x
red=no
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
	case "$(cap a -e)" in *"$(bg 1)"*) red=yes ;; esac
	sleep 0.07
done
is "typing something else makes the hint blink red" yes $red
sleep 1.5
wantnot "...for a moment" "$(bg 1)" "$(cap a -e)"
keys a 'C-\'
sleep 0.5
E=$(cap a -e)
want "after Ctrl-\\ the frame is green" "$(bg 2)" "$E"
wantnot "...all of it" "$(bg 3)" "$E"
keys a n
sleep 1

# A screen full of output from before the session: fsfw never saw it drawn,
# so it could not put it back, and uses a screen of its own instead.
$TM new-session -d -x 78 -y 22 -s b
keys b 'i=1; while [ $i -le 40 ]; do echo "from-before $i"; i=$((i + 1)); done' Enter
sleep 1
keys b 'fsfw -- sh quiet.sh ~/over3.txt' Enter
sleep 3.5
B=$(cap b)
keys b 'C-\' o
sleep 1
C=$(cap b)
want "over output it never saw: the question is shown" "wants to READ ~/over3.txt" "$B"
wantnot "...on a screen of its own" "from-before" "$B"
want "...and the old output is back afterwards" "from-before 40" "$C"
$TM kill-server
export FSFW_PROMPT_CMD="sh /test/hook.sh"

i=0
mkdir -p $H/big
while [ $i -lt 2000 ]; do
	echo $i >$H/big/f$i
	i=$((i + 1))
done
box "always allow" -- sh -c 'cat ~/big/f1' >/dev/null
now='$(cut -d" " -f1 /proc/uptime | tr -d .)' # centiseconds
t=$(box deny -- sh -c "s=$now; cat ~/big/* >/dev/null; e=$now; echo \$(( (e - s) * 10 ))")
echo "  info  reading 2000 small files through the gate: ${t} ms"

echo
if [ $FAILS = 0 ]; then echo "all passed"; else echo "$FAILS FAILED"; fi
exit $FAILS
