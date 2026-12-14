package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// level is how much access a path has. Ordered: a higher level includes the
// lower ones.
type level int

const (
	lvlDeny  level = -1
	lvlNone  level = 0 // no decision yet: ask
	lvlEnter level = 1 // directory may be looked up and listed; children are decided one by one
	lvlRead  level = 2 // whole subtree readable
	lvlWrite level = 3 // whole subtree writable
)

func (l level) String() string {
	switch l {
	case lvlDeny:
		return "deny"
	case lvlEnter:
		return "enter"
	case lvlRead:
		return "read"
	case lvlWrite:
		return "write"
	}
	return "none"
}

func parseLevel(s string) level {
	for _, l := range []level{lvlDeny, lvlEnter, lvlRead, lvlWrite} {
		if l.String() == s {
			return l
		}
	}
	return lvlNone
}

// rule grants or denies access to a path. deny/read/write cover the whole
// subtree; enter covers only the directory itself. The last path component
// may contain glob characters (e.g. ~/.histfile*).
type rule struct {
	Path    string     `json:"path"`
	Access  string     `json:"access"`
	Expires *time.Time `json:"expires,omitempty"`

	lvl   level
	depth int
	glob  bool
}

func (r *rule) prep() {
	r.Path = filepath.Clean(r.Path)
	r.lvl = parseLevel(r.Access)
	r.depth = depth(r.Path)
	r.glob = strings.ContainsAny(filepath.Base(r.Path), "*?[")
}

func (r *rule) expired(now time.Time) bool {
	return r.Expires != nil && now.After(*r.Expires)
}

func depth(p string) int {
	if p == "/" {
		return 0
	}
	return strings.Count(p, "/")
}

// covers reports whether the rule applies to path t.
func (r *rule) covers(t string) bool {
	if r.lvl == lvlEnter {
		return !r.glob && t == r.Path
	}
	if !r.glob {
		return r.Path == "/" || t == r.Path || strings.HasPrefix(t, r.Path+"/")
	}
	// Glob: match against t cut down to the rule's depth, so the rule also
	// covers anything below a matching directory.
	head := t
	for depth(head) > r.depth {
		head = filepath.Dir(head)
	}
	if depth(head) != r.depth {
		return false
	}
	ok, _ := filepath.Match(r.Path, head)
	return ok
}

// leadsTo reports whether t is a strict ancestor of something this rule allows.
func (r *rule) leadsTo(t string) bool {
	if r.lvl <= lvlNone {
		return false
	}
	return t == "/" || strings.HasPrefix(r.Path, t+"/")
}

// sshRule allows or denies one user key for one server host key.
type sshRule struct {
	Host    string     `json:"host"`    // names known for the host when the rule was made
	HostKey string     `json:"hostkey"` // SHA256 fingerprint of the server's host key
	Key     string     `json:"key"`     // SHA256 fingerprint of the user key
	KeyName string     `json:"keyname,omitempty"`
	Access  string     `json:"access"` // allow | deny
	Expires *time.Time `json:"expires,omitempty"`
}

type policyFile struct {
	Files []rule    `json:"files"`
	SSH   []sshRule `json:"ssh"`
}

// policy combines the profile's built-in rules, the rules persisted in
// policy.json (shared by all sessions), and this session's temporary grants.
type policy struct {
	mu       sync.Mutex
	path     string
	builtin  []rule
	disk     policyFile
	stamp    string
	lastStat time.Time
	temp     []rule
}

func newPolicy(path string, builtin []rule) *policy {
	for i := range builtin {
		builtin[i].prep()
	}
	p := &policy{path: path, builtin: builtin}
	p.loadLocked()
	return p
}

func (p *policy) loadLocked() {
	p.disk = policyFile{}
	if data, err := os.ReadFile(p.path); err == nil {
		_ = json.Unmarshal(data, &p.disk)
	}
	for i := range p.disk.Files {
		p.disk.Files[i].prep()
	}
	p.stamp = fileStamp(p.path)
	p.lastStat = time.Now()
}

func fileStamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d/%d", fi.ModTime().UnixNano(), fi.Size())
}

// refreshLocked picks up rules persisted by other sessions.
func (p *policy) refreshLocked() {
	if time.Since(p.lastStat) < time.Second {
		return
	}
	p.lastStat = time.Now()
	if fileStamp(p.path) != p.stamp {
		p.loadLocked()
	}
}

// level returns the access level of path: the most specific rule covering it
// wins (deny beats allow on a tie), and any ancestor of an allowed path can at
// least be entered so the allowed path stays reachable.
func (p *policy) level(path string) level {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshLocked()

	now := time.Now()
	best, bestDepth, bestGlob := lvlNone, -1, true
	leads := false
	for _, set := range [][]rule{p.builtin, p.disk.Files, p.temp} {
		for i := range set {
			r := &set[i]
			if r.lvl == lvlNone || r.expired(now) {
				continue
			}
			if r.leadsTo(path) {
				leads = true
			}
			if !r.covers(path) {
				continue
			}
			switch {
			case r.depth > bestDepth, r.depth == bestDepth && bestGlob && !r.glob:
				best, bestDepth, bestGlob = r.lvl, r.depth, r.glob
			case r.depth == bestDepth && r.glob == bestGlob:
				if r.lvl == lvlDeny || (best != lvlDeny && r.lvl > best) {
					best = r.lvl
				}
			}
		}
	}
	if leads && best < lvlEnter {
		return lvlEnter
	}
	return best
}

// grant records a decision. With persist it goes to policy.json, otherwise it
// lasts for this session (or until expires).
func (p *policy) grant(path string, lvl level, expires *time.Time, persist bool) error {
	r := rule{Path: path, Access: lvl.String(), Expires: expires}
	r.prep()
	if !persist {
		p.mu.Lock()
		p.temp = append(dropPath(p.temp, r.Path), r)
		p.mu.Unlock()
		return nil
	}
	return p.mutate(func(f *policyFile) {
		f.Files = append(dropPath(f.Files, r.Path), r)
	})
}

func dropPath(rules []rule, path string) []rule {
	now := time.Now()
	out := rules[:0:0]
	for _, r := range rules {
		if r.Path != path && !r.expired(now) {
			out = append(out, r)
		}
	}
	return out
}

// sshLevel returns "allow", "deny" or "" for a user key on a host.
func (p *policy) sshLevel(hostKey, key string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshLocked()
	now := time.Now()
	res := ""
	for _, r := range p.disk.SSH {
		if r.HostKey != hostKey || r.Key != key || (r.Expires != nil && now.After(*r.Expires)) {
			continue
		}
		if r.Access == "deny" {
			return "deny"
		}
		res = r.Access
	}
	return res
}

func (p *policy) grantSSH(r sshRule) error {
	return p.mutate(func(f *policyFile) {
		now := time.Now()
		out := f.SSH[:0:0]
		for _, o := range f.SSH {
			same := o.HostKey == r.HostKey && o.Key == r.Key
			if !same && (o.Expires == nil || now.Before(*o.Expires)) {
				out = append(out, o)
			}
		}
		f.SSH = append(out, r)
	})
}

// mutate applies fn to the on-disk policy under a file lock, so concurrent
// sessions don't lose each other's rules.
func (p *policy) mutate(fn func(*policyFile)) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	lock, err := os.OpenFile(p.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}

	p.loadLocked()
	fn(&p.disk)
	data, err := json.MarshalIndent(&p.disk, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p.path); err != nil {
		return err
	}
	p.loadLocked()
	return nil
}
