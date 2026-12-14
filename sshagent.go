package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// sshProxy is the only ssh-agent the sandbox can reach. Private keys stay on
// the host side (loaded from ~/.ssh, and/or held by the user's real agent);
// every signature is checked against per-host policy first.
//
// What a signature is *for* comes from the request itself, not from anything
// the sandbox claims: OpenSSH binds each agent connection to the server it
// authenticated (session-bind@openssh.com carries the server's host key and
// its signature over the session id), and the data to be signed names that
// session. A signature approved for one host is useless against another.
type sshProxy struct {
	pol      *policy
	br       *broker
	home     string
	upstream string // the user's own agent socket, "" if none
	keyring  agent.Agent
	names    map[string]string // key fingerprint -> file name
	locked   []string          // passphrase-protected key files we could not load
}

func newSSHProxy(pol *policy, br *broker, home string) *sshProxy {
	p := &sshProxy{pol: pol, br: br, home: home, upstream: os.Getenv("SSH_AUTH_SOCK"),
		keyring: agent.NewKeyring(), names: make(map[string]string)}
	dir := filepath.Join(home, ".ssh")
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		fi, err := os.Stat(filepath.Join(dir, e.Name()))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || !isPrivateKey(data) {
			continue
		}
		key, err := ssh.ParseRawPrivateKey(data)
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			p.locked = append(p.locked, e.Name())
			continue
		}
		if err != nil || p.keyring.Add(agent.AddedKey{PrivateKey: key, Comment: e.Name()}) != nil {
			continue
		}
	}
	if keys, err := p.keyring.List(); err == nil {
		for _, k := range keys {
			p.names[ssh.FingerprintSHA256(k)] = k.Comment
		}
	}
	return p
}

func isPrivateKey(data []byte) bool {
	head := data
	if len(head) > 256 {
		head = head[:256]
	}
	return bytes.Contains(head, []byte("PRIVATE KEY-----")) || bytes.HasPrefix(head, []byte("PuTTY-User-Key-File"))
}

func (p *sshProxy) keyNames() []string {
	var out []string
	for _, n := range p.names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (p *sshProxy) listen(path string) error {
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				ac := &agentConn{p: p, binds: make(map[string]ssh.PublicKey)}
				if p.upstream != "" {
					if uc, err := net.Dial("unix", p.upstream); err == nil {
						defer uc.Close()
						ac.up = agent.NewClient(uc)
					}
				}
				_ = agent.ServeAgent(ac, c)
			}()
		}
	}()
	return nil
}

// agentConn is one client connection to the proxy (one ssh process).
type agentConn struct {
	p  *sshProxy
	up agent.ExtendedAgent

	mu    sync.Mutex
	binds map[string]ssh.PublicKey // session id -> server host key, verified
	via   string                   // set when the connection is a forwarded agent
}

var errNotAllowed = errors.New("not permitted in the fsfw sandbox")

func (c *agentConn) List() ([]*agent.Key, error) {
	keys, _ := c.p.keyring.List()
	if c.up != nil {
		more, _ := c.up.List()
		keys = append(keys, more...)
	}
	return keys, nil
}

func (c *agentConn) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

func (c *agentConn) Add(agent.AddedKey) error       { return errNotAllowed }
func (c *agentConn) Remove(ssh.PublicKey) error     { return errNotAllowed }
func (c *agentConn) RemoveAll() error               { return errNotAllowed }
func (c *agentConn) Lock([]byte) error              { return errNotAllowed }
func (c *agentConn) Unlock([]byte) error            { return errNotAllowed }
func (c *agentConn) Signers() ([]ssh.Signer, error) { return nil, errNotAllowed }

// Wire formats, see OpenSSH PROTOCOL.agent and RFC 4252 section 7.
type sessionBindMsg struct {
	HostKey    []byte
	SessionID  []byte
	Signature  []byte
	Forwarding bool
}

type userAuthMsg struct {
	SessionID []byte
	Type      byte
	User      string
	Service   string
	Method    string
	HasSig    bool
	Algo      string
	PubKey    []byte
	Rest      []byte `ssh:"rest"`
}

type hostBoundTail struct {
	HostKey []byte
	Rest    []byte `ssh:"rest"`
}

type sshSigMsg struct {
	Namespace string
	Reserved  string
	HashAlgo  string
	Hash      string
}

const (
	extSessionBind  = "session-bind@openssh.com"
	methodHostBound = "publickey-hostbound-v00@openssh.com"
	msgUserAuthReq  = 50
	sshSigMagic     = "SSHSIG"
)

func (c *agentConn) Extension(extType string, contents []byte) ([]byte, error) {
	if extType != extSessionBind {
		return nil, agent.ErrExtensionUnsupported
	}
	var m sessionBindMsg
	if err := ssh.Unmarshal(contents, &m); err != nil {
		return nil, err
	}
	hostKey, err := ssh.ParsePublicKey(m.HostKey)
	if err != nil {
		return nil, err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(m.Signature, &sig); err != nil {
		return nil, err
	}
	// The server signed the session id during key exchange: proof that this
	// session really is with the holder of that host key.
	if err := hostKey.Verify(m.SessionID, &sig); err != nil {
		return nil, fmt.Errorf("session-bind: %w", err)
	}
	c.mu.Lock()
	c.binds[string(m.SessionID)] = hostKey
	if m.Forwarding {
		c.via = c.p.hostNames(hostKey)
	}
	c.mu.Unlock()
	if c.up != nil {
		_, _ = c.up.Extension(extType, contents) // keep destination-constrained keys working
	}
	return nil, nil
}

// destination is what a signature request is for.
type destination struct {
	id    string // host key fingerprint, or a pseudo id for non-login signatures
	name  string // how to show it to the user
	user  string
	known bool
	lines []string
}

// classify works out the destination of a signature request from its content.
func (c *agentConn) classify(key ssh.PublicKey, data []byte) (destination, error) {
	if bytes.HasPrefix(data, []byte(sshSigMagic)) {
		var m sshSigMsg
		if err := ssh.Unmarshal(data[len(sshSigMagic):], &m); err != nil {
			return destination{}, err
		}
		return destination{id: "sshsig:" + m.Namespace, known: true,
			name: fmt.Sprintf("%q signatures (ssh-keygen -Y sign, e.g. git commit signing)", m.Namespace)}, nil
	}

	var m userAuthMsg
	if err := ssh.Unmarshal(data, &m); err != nil || m.Type != msgUserAuthReq {
		return destination{}, errors.New("unrecognised signature request")
	}
	if m.Service != "ssh-connection" || !bytes.Equal(m.PubKey, key.Marshal()) {
		return destination{}, errors.New("malformed authentication request")
	}

	c.mu.Lock()
	bound := c.binds[string(m.SessionID)]
	via := c.via
	c.mu.Unlock()

	var hostKey ssh.PublicKey
	switch {
	case m.Method == methodHostBound:
		// The server's host key is part of what gets signed; a server with a
		// different key will reject the signature.
		var t hostBoundTail
		if err := ssh.Unmarshal(m.Rest, &t); err != nil {
			return destination{}, err
		}
		hk, err := ssh.ParsePublicKey(t.HostKey)
		if err != nil {
			return destination{}, err
		}
		if bound != nil && !bytes.Equal(bound.Marshal(), hk.Marshal()) {
			return destination{}, errors.New("host key does not match the bound session")
		}
		hostKey = hk
	case m.Method == "publickey" && bound != nil:
		hostKey = bound
	default:
		// No proof of which server this is for: never covered by a host rule.
		return destination{id: "unbound", user: m.User,
			name:  "an UNVERIFIED server (the ssh client did not bind this session to a host key)",
			lines: []string{"cannot tell which host this signature is for; saying yes trusts the sandbox's word"}}, nil
	}

	d := destination{id: ssh.FingerprintSHA256(hostKey), user: m.User}
	names := c.p.hostNames(hostKey)
	d.known = names != ""
	if d.known {
		d.name = names
	} else {
		d.name = "an UNKNOWN host (not in your known_hosts)"
	}
	d.lines = append(d.lines, fmt.Sprintf("host key %s %s", hostKey.Type(), d.id))
	if via != "" {
		d.lines = append(d.lines, "through agent forwarding from "+via)
	}
	return d, nil
}

func (c *agentConn) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	dest, err := c.classify(key, data)
	if err != nil {
		return nil, err
	}
	keyFP := ssh.FingerprintSHA256(key)
	keyName := c.p.names[keyFP]
	if keyName == "" {
		keyName = c.upstreamComment(key)
	}
	if !c.p.authorize(dest, keyFP, keyName) {
		return nil, fmt.Errorf("fsfw: key %s not allowed for %s", keyName, dest.name)
	}
	if _, ok := c.p.names[keyFP]; ok {
		return c.p.keyring.(agent.ExtendedAgent).SignWithFlags(key, data, flags)
	}
	if c.up != nil {
		return c.up.SignWithFlags(key, data, flags)
	}
	return nil, errors.New("no such key")
}

func (c *agentConn) upstreamComment(key ssh.PublicKey) string {
	if c.up != nil {
		keys, _ := c.up.List()
		for _, k := range keys {
			if bytes.Equal(k.Marshal(), key.Marshal()) && k.Comment != "" {
				return k.Comment
			}
		}
	}
	return ssh.FingerprintSHA256(key)
}

// authorize applies the per-host key policy, asking the user when it is silent.
func (p *sshProxy) authorize(dest destination, keyFP, keyName string) bool {
	switch p.pol.sshLevel(dest.id, keyFP) {
	case "allow":
		return true
	case "deny":
		return false
	}
	who := dest.name
	if dest.user != "" {
		who = dest.user + "@" + who
	}
	title := fmt.Sprintf("ssh: use key %s to log in as %s", keyName, who)
	if strings.HasPrefix(dest.id, "sshsig:") {
		title = fmt.Sprintf("ssh: use key %s for %s", keyName, dest.name)
	}
	lines := append([]string{}, dest.lines...)
	lines = append(lines, "user key "+keyFP)

	opts := []option{
		{"n", "deny"},
		{"o", "allow once: " + keyName + " for " + dest.name},
	}
	hint := "[o]nce"
	// Only a host we can actually identify gets a standing rule.
	if dest.id != "unbound" {
		opts = append(opts,
			option{"d", "allow for a day: " + keyName + " for " + dest.name},
			option{"a", "always allow: " + keyName + " for " + dest.name},
			option{"N", "never allow " + keyName + " for " + dest.name})
		hint += " [d]ay [a]lways [n]o [N]ever"
	} else {
		hint += " [n]o"
	}

	key := p.br.ask(context.Background(), title, lines, hint, opts)
	r := sshRule{Host: dest.name, HostKey: dest.id, Key: keyFP, KeyName: keyName, Access: "allow"}
	switch key {
	case "o":
		return true
	case "d":
		t := time.Now().Add(24 * time.Hour)
		r.Expires = &t
		_ = p.pol.grantSSH(r)
		return true
	case "a":
		_ = p.pol.grantSSH(r)
		return true
	case "N":
		r.Access = "deny"
		_ = p.pol.grantSSH(r)
	}
	return false
}

// hostNames looks a host key up in the user's real known_hosts files — the
// ones on the host, which the sandbox cannot edit — and returns the names it
// is known by, or "" if it is not there.
func (p *sshProxy) hostNames(hostKey ssh.PublicKey) string {
	want := base64.StdEncoding.EncodeToString(hostKey.Marshal())
	seen := make(map[string]bool)
	var names []string
	hashed := false
	for _, f := range []string{
		filepath.Join(p.home, ".ssh", "known_hosts"),
		filepath.Join(p.home, ".ssh", "known_hosts2"),
		"/etc/ssh/ssh_known_hosts",
	} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "@") {
				continue // comments, @revoked and @cert-authority lines name no single host
			}
			if f[1] != hostKey.Type() || f[2] != want {
				continue
			}
			for _, h := range strings.Split(f[0], ",") {
				if strings.HasPrefix(h, "|") {
					hashed = true
				} else if !seen[h] {
					seen[h] = true
					names = append(names, h)
				}
			}
		}
	}
	if len(names) > 4 {
		names = append(names[:4], "...")
	}
	if len(names) == 0 && hashed {
		return "a known host (hashed known_hosts entry)"
	}
	return strings.Join(names, ",")
}
