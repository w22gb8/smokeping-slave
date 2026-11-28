package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const protocol = "2"

var enableCache bool

// ---------------------------------------------------------------- file helpers
func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func saveLines(path string, lines []string) error {
	if len(lines) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	for _, l := range lines {
		w.WriteString(l)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---------------------------------------------------------------- master client
type Client struct {
	URL, Slave, Secret string
	ConfigTime         string
	ConfigCache        string
	HTTP               *http.Client
}

func (c *Client) sign(b []byte) string {
	m := hmac.New(md5.New, []byte(c.Secret))
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

// POST 提交数据 Keep-Alive 已断开连接重试机制
func (c *Client) post(payload []byte, contentType string) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequest("POST", c.URL, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("User-Agent", "smokeping-slave-go/3.0")

		reused := false
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
		}))

		resp, err := c.HTTP.Do(req)
		if err == nil {
			return resp, nil
		}

		var ne net.Error
		if attempt == 0 && reused && !(errors.As(err, &ne) && ne.Timeout()) {
			// 清理池子中所有可能老化的废弃连接，强制全新建立 TCP 握手重试一次
			log.Printf("keep-alive connection broken (%v), closing idle connections and retrying...", err)
			c.HTTP.CloseIdleConnections()
			continue
		}
		return nil, err
	}
}

func (c *Client) Submit(data string) (map[string]any, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("slave", c.Slave)
	_ = w.WriteField("key", c.sign([]byte(data)))
	_ = w.WriteField("protocol", protocol)
	_ = w.WriteField("data", data)
	_ = w.WriteField("config_time", c.ConfigTime)
	if err := w.Close(); err != nil {
		return nil, err
	}
	//req, err := http.NewRequest("POST", c.URL, &buf)
	//if err != nil {
	//	return nil, err
	//}
	//req.Header.Set("Content-Type", w.FormDataContentType())
	//req.Header.Set("User-Agent", "smokeping-slave-go/3.0")
	//resp, err := c.HTTP.Do(req)
	resp, err := c.post(buf.Bytes(), w.FormDataContentType())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("master said %s", resp.Status)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/smokeping-config") {
		if !strings.Contains(string(body), "OK") {
			return nil, fmt.Errorf("master said: %s", strings.TrimSpace(string(body)))
		}
		return nil, nil
	}
	if p := resp.Header.Get("Protocol"); p != protocol {
		return nil, fmt.Errorf("master protocol %q, expected %s", p, protocol)
	}
	if !strings.EqualFold(resp.Header.Get("Key"), c.sign(body)) {
		return nil, errors.New("master config has wrong HMAC key")
	}
	cfg, err := c.parseConfig(body)
	if err != nil {
		return nil, err
	}
	if enableCache {
		_ = writeFileAtomic(c.ConfigCache, body)
	}
	return cfg, nil
}

func (c *Client) parseConfig(body []byte) (map[string]any, error) {
	v, err := parsePerl(string(body))
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("config is not a hash")
	}
	if l := str(cfg["__last"]); l != "" {
		c.ConfigTime = l
	}
	return cfg, nil
}

func (c *Client) LoadCachedConfig() (map[string]any, error) {
	if c.ConfigCache == "" {
		return nil, errors.New("config cache disabled")
	}
	b, err := os.ReadFile(c.ConfigCache)
	if err != nil {
		return nil, err
	}
	return c.parseConfig(b)
}

// ---------------------------------------------------- tiny Data::Dumper parser
type pp struct {
	s string
	i int
}

func parsePerl(s string) (any, error) {
	p := &pp{s: s}
	p.skip()
	if p.peek() == '$' {
		j := strings.Index(s, "=")
		if j < 0 {
			return nil, errors.New("bad dump header")
		}
		p.i = j + 1
	}
	return p.val()
}
func (p *pp) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}
func (p *pp) skip() {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			p.i++
		case c == '#':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}
func (p *pp) expect(tok string) error {
	p.skip()
	if !strings.HasPrefix(p.s[p.i:], tok) {
		return fmt.Errorf("expected %q at %d", tok, p.i)
	}
	p.i += len(tok)
	return nil
}
func (p *pp) val() (any, error) {
	p.skip()
	if p.i >= len(p.s) {
		return nil, errors.New("unexpected EOF")
	}
	rest := p.s[p.i:]
	switch {
	case rest[0] == '{':
		p.i++
		m := map[string]any{}
		for {
			p.skip()
			if p.peek() == '}' {
				p.i++
				return m, nil
			}
			k, err := p.val()
			if err != nil {
				return nil, err
			}
			p.skip()
			if strings.HasPrefix(p.s[p.i:], "=>") {
				p.i += 2
			} else if p.peek() == ',' {
				p.i++
			} else {
				return nil, fmt.Errorf("expected =>")
			}
			v, err := p.val()
			if err != nil {
				return nil, err
			}
			m[fmt.Sprint(k)] = v
			p.skip()
			if p.peek() == ',' {
				p.i++
			}
		}
	case rest[0] == '[':
		p.i++
		var a []any
		for {
			p.skip()
			if p.peek() == ']' {
				p.i++
				return a, nil
			}
			v, err := p.val()
			if err != nil {
				return nil, err
			}
			a = append(a, v)
			p.skip()
			if p.peek() == ',' {
				p.i++
			}
		}
	case rest[0] == '\'':
		p.i++
		var sb strings.Builder
		for p.i < len(p.s) {
			c := p.s[p.i]
			if c == '\\' && p.i+1 < len(p.s) && (p.s[p.i+1] == '\\' || p.s[p.i+1] == '\'') {
				sb.WriteByte(p.s[p.i+1])
				p.i += 2
				continue
			}
			p.i++
			if c == '\'' {
				return sb.String(), nil
			}
			sb.WriteByte(c)
		}
		return nil, errors.New("unterminated string")
	case rest[0] == '"':
		p.i++
		var sb strings.Builder
		for p.i < len(p.s) {
			c := p.s[p.i]
			if c == '\\' && p.i+1 < len(p.s) {
				switch n := p.s[p.i+1]; n {
				case 'n':
					sb.WriteByte('\n')
				case 't':
					sb.WriteByte('\t')
				default:
					sb.WriteByte(n)
				}
				p.i += 2
				continue
			}
			p.i++
			if c == '"' {
				return sb.String(), nil
			}
			sb.WriteByte(c)
		}
		return nil, errors.New("unterminated string")
	case rest[0] == '\\':
		p.i++
		return p.val()
	case strings.HasPrefix(rest, "bless("):
		p.i += 6
		v, err := p.val()
		if err != nil {
			return nil, err
		}
		_ = p.expect(",")
		_, _ = p.val()
		return v, p.expect(")")
	default:
		j := p.i
		for j < len(p.s) && !strings.ContainsRune(" \t\r\n,;)}]=", rune(p.s[j])) {
			j++
		}
		if j == p.i {
			return nil, fmt.Errorf("unexpected %q", p.s[p.i])
		}
		tok := p.s[p.i:j]
		p.i = j
		if tok == "undef" {
			return nil, nil
		}
		return tok, nil
	}
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int, int64, float64:
		return fmt.Sprint(x)
	default:
		return ""
	}
}
func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// splitArgs splits on whitespace but keeps quoted sections together (quotes are kept in the token).
func splitArgs(s string) []string {
	var out []string
	var sb strings.Builder
	var q rune
	for _, r := range s {
		switch {
		case q != 0:
			sb.WriteRune(r)
			if r == q {
				q = 0
			}
		case r == '"' || r == '\'':
			q = r
			sb.WriteRune(r)
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if sb.Len() > 0 {
				out = append(out, sb.String())
				sb.Reset()
			}
		default:
			sb.WriteRune(r)
		}
	}
	if sb.Len() > 0 {
		out = append(out, sb.String())
	}
	return out
}

// pctDecode 只解码合法的 %XX（%20 空格、%26 &、%3D = ...），其余字符原样保留。
// 不能用 url.QueryUnescape：值里常有 %host% 这类非法转义会导致整体失败，且它会把 + 当成空格。
func pctDecode(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if b, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				sb.WriteByte(byte(b))
				i += 2
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func unquote(a string) string {
	if len(a) >= 2 && (a[0] == '"' || a[0] == '\'') && a[len(a)-1] == a[0] {
		return a[1 : len(a)-1]
	}
	return a
}

// 私有参数写法（写在 extraargs 里，可出现多次）：
//
//	@<slave名>:key=value&key2=value2
//
// 值支持 URL 转义（空格写 %20，& 写 %26）；整个 token 也可以用引号包起来。
// 只有 slave 名匹配的才生效，所有 @ 开头的私有参数都会从 extraargs 中剔除。
// key 为 extraargs 时追加到 extraargs 末尾，其它 key（server/timeout/pings/host...）直接覆盖。
var privArgRe = regexp.MustCompile(`^@([A-Za-z0-9_.-]+):([A-Za-z0-9_]+=.*)$`)

func applySlaveArgs(set map[string]string, slave string) {
	ea := set["extraargs"]
	if ea == "" {
		return
	}
	var clean, extra []string
	for _, a := range splitArgs(ea) {
		m := privArgRe.FindStringSubmatch(unquote(a))
		if m == nil {
			clean = append(clean, a)
			continue
		}
		if m[1] != slave {
			continue // 发给别的 slave 的参数
		}
		for _, kv := range strings.Split(m[2], "&") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				continue
			}
			v = pctDecode(v)
			if k == "extraargs" {
				extra = append(extra, v)
			} else {
				set[k] = v
			}
		}
	}
	set["extraargs"] = strings.TrimSpace(strings.Join(append(clean, extra...), " "))
}

// ---------------------------------------------------------------- target list
type Target struct {
	Path, Host string
	Probe      string
	Type       string
	Pings      int
	Step       int
	Forks      int
	Props      map[string]string
	IsV6       bool
}

func (t Target) prop(k, def string) string {
	if v := t.Props[k]; v != "" {
		return v
	}
	return def
}

func (t Target) timeout(def time.Duration) time.Duration {
	if f, err := strconv.ParseFloat(t.Props["timeout"], 64); err == nil && f > 0 {
		return time.Duration(f * float64(time.Second))
	}
	return def
}

func scalars(m map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if s := str(v); s != "" {
			out[k] = s
		}
	}
	return out
}

func resolveProbe(probes map[string]any, name string) (string, map[string]string) {
	if m, ok := probes[name].(map[string]any); ok {
		return name, scalars(m)
	}
	for typ, v := range probes {
		if m, ok := v.(map[string]any); ok {
			if sub, ok := m[name].(map[string]any); ok {
				set := scalars(m)
				for k, x := range scalars(sub) {
					set[k] = x
				}
				return typ, set
			}
		}
	}
	return name, map[string]string{}
}

func extractTargets(cfg map[string]any, mySlaveName string) (targets []Target) {
	dbStep, dbPings := 300, 20
	if db, ok := cfg["Database"].(map[string]any); ok {
		if n := atoi(str(db["step"])); n > 0 {
			dbStep = n
		}
		if n := atoi(str(db["pings"])); n > 0 {
			dbPings = n
		}
	}
	probes, _ := cfg["Probes"].(map[string]any)
	root, _ := cfg["Targets"].(map[string]any)
	var walk func(n map[string]any, path, probe string, inh map[string]string)
	walk = func(n map[string]any, path, probe string, parent map[string]string) {
		inh := map[string]string{}
		for k, v := range parent {
			inh[k] = v
		}
		for k, v := range scalars(n) {
			inh[k] = v
		}
		if p := str(n["probe"]); p != "" {
			probe = p
		}
		if h := str(n["host"]); h != "" && !strings.HasPrefix(h, "/") {
			typ, set := resolveProbe(probes, probe)
			for k, v := range inh {
				set[k] = v
			}

			applySlaveArgs(set, mySlaveName) // @<slave>:k=v&k2=v2
			if hv := set["host"]; hv != "" {
				h = hv // 私有参数也可以覆盖 host
			}

			pings := dbPings
			if x := atoi(set["pings"]); x > 0 {
				pings = x
			}
			step := dbStep
			if x := atoi(set["step"]); x > 0 {
				step = x
			}
			fks := atoi(set["forks"])
			if fks < 1 {
				fks = 1
			}
			if fks > pings {
				fks = pings
			}

			// ====== 根据你的思路：在最源头直接判断并锁定状态 ======
			isV6 := false
			if strings.Contains(typ, "FPing6") || strings.Contains(probe, "FPing6") {
				isV6 = true
			} else if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
				isV6 = true
			}

			// 将 isV6 状态值一并写入 Target 结构体，终身携带
			targets = append(targets, Target{
				Path: path, Host: h, Probe: probe, Type: typ,
				Pings: pings, Step: step, Forks: fks, Props: set,
				IsV6: isV6, // 存入变量状态值
			})
		}
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if strings.HasPrefix(k, "__") {
				continue
			}
			if m, ok := n[k].(map[string]any); ok {
				walk(m, path+"/"+k, probe, inh)
			}
		}
	}
	if root != nil {
		walk(root, "", "", nil)
	}
	return
}

// ---------------------------------------------------------------- probers
// 接口改造：增加 forkIdx 支持独立资源调度
type Prober interface {
	Ping(forkIdx int) (time.Duration, error)
}

type opts struct {
	tcpPort, curlURL, curlProxy, dnsName string
	timeout                              time.Duration
}

type factory struct {
	o      opts
	router *icmpRouter
}

func (f *factory) new(mode string, t Target) (Prober, error) {
	switch mode {
	case "icmp":
		if f.router == nil {
			return nil, errors.New("ICMP router unavailable")
		}

		// 遵循你的法则：直接判断状态，不再重复计算
		if t.IsV6 && f.router.conn6 == nil {
			return nil, errors.New("ICMPv6 socket unavailable (check privileges)")
		}
		if !t.IsV6 && f.router.conn4 == nil {
			return nil, errors.New("ICMPv4 socket unavailable (check privileges)")
		}
		return &icmpProber{r: f.router, host: t.Host, isV6: t.IsV6, timeout: t.timeout(f.o.timeout), ip: net.ParseIP(t.Host)}, nil
	case "tcp":
		addr := t.Host
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(t.Host, t.prop("port", f.o.tcpPort))
		}
		return &tcpProber{addr, t.timeout(f.o.timeout)}, nil
	case "curl":
		return f.newCurl(t) // 内部实现了 Per-Fork 的完全隔离环境
	case "dns":
		return f.newDNS(t), nil
	}
	return nil, fmt.Errorf("unknown mode %q", mode)
}

// ==== ICMP Multiplexer ====
type icmpRouter struct {
	conn4  *icmp.PacketConn
	priv4  bool
	conn6  *icmp.PacketConn
	priv6  bool
	id     int
	seq    uint32
	m      sync.Map
	closed atomic.Bool
}

func listenICMP4() (*icmp.PacketConn, bool, error) {
	if c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		return c, true, nil
	}
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	return c, false, err
}

func listenICMP6() (*icmp.PacketConn, bool, error) {
	if c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::"); err == nil {
		return c, true, nil
	}
	c, err := icmp.ListenPacket("udp6", "::")
	return c, false, err
}

func newICMPRouter(needV4, needV6 bool, onFatal func(error)) (*icmpRouter, error) {
	r := &icmpRouter{id: os.Getpid() & 0xffff}
	if needV4 {
		if c, priv, err := listenICMP4(); err == nil {
			if !priv {
				log.Printf("ICMPv4: using unprivileged UDP mode")
			}
			r.conn4, r.priv4 = c, priv
			go r.receiveLoop4(onFatal)
		} else {
			log.Printf("warning: ICMPv4 socket init failed: %v", err)
		}
	}
	if needV6 {
		if c, priv, err := listenICMP6(); err == nil {
			if !priv {
				log.Printf("ICMPv6: using unprivileged UDP mode")
			}
			r.conn6, r.priv6 = c, priv
			go r.receiveLoop6(onFatal)
		} else {
			log.Printf("warning: ICMPv6 socket init failed: %v", err)
		}
	}
	if r.conn4 == nil && r.conn6 == nil {
		return nil, errors.New("no ICMP sockets available (both IPv4 and IPv6 failed or unneeded)")
	}
	return r, nil
}

func (r *icmpRouter) Close() {
	r.closed.Store(true)
	if r.conn4 != nil {
		r.conn4.Close()
	}
	if r.conn6 != nil {
		r.conn6.Close()
	}
}

func (r *icmpRouter) receiveLoop4(onFatal func(error)) {
	buf := make([]byte, 1500)
	for {
		n, _, err := r.conn4.ReadFrom(buf)
		if err != nil {
			if !r.closed.Load() {
				onFatal(fmt.Errorf("icmp4 receive loop: %w", err))
			}
			return
		}
		if n < 8 || buf[0] != 0 { // 0 为 ipv4.ICMPTypeEchoReply
			continue
		}
		rcvTime := time.Now()
		m, err := icmp.ParseMessage(1, buf[:n]) // Protocol 1 为 ICMPv4
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && (!r.priv4 || e.ID == r.id) {
			if ch, ok := r.m.Load(uint16(e.Seq)); ok {
				select {
				case ch.(chan time.Time) <- rcvTime:
				default:
				}
			}
		}
	}
}

func (r *icmpRouter) receiveLoop6(onFatal func(error)) {
	buf := make([]byte, 1500)
	for {
		n, _, err := r.conn6.ReadFrom(buf)
		if err != nil {
			if !r.closed.Load() {
				onFatal(fmt.Errorf("icmp6 receive loop: %w", err))
			}
			return
		}
		if n < 8 || buf[0] != 129 { // 129 为 ipv6.ICMPTypeEchoReply
			continue
		}
		rcvTime := time.Now()
		m, err := icmp.ParseMessage(58, buf[:n]) // Protocol 58 为 ICMPv6
		if err != nil || m.Type != ipv6.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && (!r.priv6 || e.ID == r.id) {
			if ch, ok := r.m.Load(uint16(e.Seq)); ok {
				select {
				case ch.(chan time.Time) <- rcvTime:
				default:
				}
			}
		}
	}
}

type resolvedIP struct {
	ip net.IP
	at time.Time
}

type icmpProber struct {
	r       *icmpRouter
	host    string
	isV6    bool // 记录当前目标是否强制走 IPv6 链路
	ip      net.IP
	timeout time.Duration
	cur     atomic.Pointer[resolvedIP]
}

func (p *icmpProber) target() (net.IP, error) {
	cur := p.cur.Load()
	if cur != nil && time.Since(cur.at) < 1*time.Minute {
		return cur.ip, nil
	}

	network := "ip4"
	if p.isV6 {
		network = "ip6"
	}

	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, network, p.host)
	if err != nil {
		if cur != nil {
			return cur.ip, nil
		}
		return nil, err
	}

	if len(ips) > 0 {
		p.cur.Store(&resolvedIP{ips[0], time.Now()})
		return ips[0], nil
	}

	return nil, errors.New("no suitable IP found")
}

func (p *icmpProber) Ping(forkIdx int) (time.Duration, error) {
	ip := p.ip
	// 发送请求时，检测到是 IPv6 地址就直接走 ICMPv6 逻辑
	isV6IP := p.isV6
	if ip == nil {
		var err error
		ip, err = p.target()
		if err != nil {
			return 0, err
		}
	}

	seq := uint16(atomic.AddUint32(&p.r.seq, 1))
	ch := make(chan time.Time, 1)
	p.r.m.Store(seq, ch)
	defer p.r.m.Delete(seq)

	var b []byte
	var dst net.Addr = &net.IPAddr{IP: ip}

	if isV6IP {
		b, _ = (&icmp.Message{
			Type: ipv6.ICMPTypeEchoRequest,
			Body: &icmp.Echo{ID: p.r.id, Seq: int(seq), Data: []byte("smokeping")},
		}).Marshal(nil)
		if !p.r.priv6 {
			dst = &net.UDPAddr{IP: ip}
		}
	} else {
		b, _ = (&icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Body: &icmp.Echo{ID: p.r.id, Seq: int(seq), Data: []byte("smokeping")},
		}).Marshal(nil)
		if !p.r.priv4 {
			dst = &net.UDPAddr{IP: ip}
		}
	}

	start := time.Now()

	if isV6IP {
		if _, err := p.r.conn6.WriteTo(b, dst); err != nil {
			return 0, err
		}
	} else {
		if _, err := p.r.conn4.WriteTo(b, dst); err != nil {
			return 0, err
		}
	}

	timer := time.NewTimer(p.timeout)
	defer timer.Stop()

	select {
	case rcvTime := <-ch:
		return rcvTime.Sub(start), nil
	case <-timer.C:
		return 0, errors.New("timeout")
	}
}

// ---- tcp
type tcpProber struct {
	addr    string
	timeout time.Duration
}

func (p *tcpProber) Ping(forkIdx int) (time.Duration, error) {
	start := time.Now()
	c, err := net.DialTimeout("tcp", p.addr, p.timeout)
	if err != nil {
		return 0, err
	}
	c.Close()
	return time.Since(start), nil
}

// ---- curl
func yes(s string) bool { return s == "yes" || s == "1" || s == "true" }

type curlArgs struct {
	proxy, user      string
	insecure, follow bool
	err              error
}

func parseExtraArgs(s string) (o curlArgs) {
	f := splitArgs(s)
	for i := 0; i < len(f); i++ {
		k := strings.Trim(f[i], `"'`)
		v := ""
		if idx := strings.IndexByte(k, '='); idx >= 0 {
			v = k[idx+1:]
			k = k[:idx]
		}
		next := func() string {
			if v != "" {
				return strings.Trim(v, `"'`)
			}
			if i+1 < len(f) {
				i++
				return strings.Trim(f[i], `"'`)
			}
			return ""
		}
		switch k {
		// 强制转换为远端解析格式
		case "--socks4", "--socks4a", "--socks5", "--socks5-hostname", "--socks5h":
			addr := next()
			addr = strings.TrimPrefix(addr, "socks5://")
			addr = strings.TrimPrefix(addr, "socks5h://")
			o.proxy = "socks5://" + addr
		case "-x", "--proxy":
			o.proxy = next()
		case "-U", "--proxy-user":
			o.user = next()
		case "-k", "--insecure":
			o.insecure = true
		case "-L", "--location":
			o.follow = true
		}
	}
	return
}

type curlProber struct {
	cls []*http.Client // 每个 fork 队列一个专属完全独立的 Client 环境
	req *http.Request
}

func (p *curlProber) Ping(forkIdx int) (time.Duration, error) {
	// 每次独立 Clone Request 保证绝对的并发安全
	req := p.req.Clone(context.Background())
	start := time.Now()
	resp, err := p.cls[forkIdx].Do(req)
	if err != nil {
		return 0, err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

func (f *factory) newCurl(t Target) (Prober, error) {
	o := parseExtraArgs(t.Props["extraargs"])
	if o.err != nil {
		return nil, o.err
	}
	proxy := f.o.curlProxy
	if p := t.Props["proxy"]; p != "" {
		proxy = p
	}
	if o.proxy != "" {
		proxy = o.proxy
	}

	if proxy != "" {
		//log.Printf("[🔥 成功] Curl [%s] 代理已装载: %s (强效远端解析)", t.Path, proxy)
	}

	//fks := atoi(t.prop("forks", "1"))
	//if fks < 1 {
	//	fks = 1
	//}
	//if fks > t.Pings {
	//	fks = t.Pings
	//}
	fks := t.Forks

	insecure := o.insecure || yes(t.Props["insecure_ssl"])
	cls := make([]*http.Client, fks)

	// ====== 核心优化：按 Fork 数量分配完全隔离且无缓存的 Transport ======
	for i := 0; i < fks; i++ {
		tr := &http.Transport{
			DisableKeepAlives: true, // 极其关键：确保每次均为最真实的 DNS+TCP+TLS 完整延迟
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: insecure},
		}
		if proxy != "" {
			pStr := proxy
			if !strings.Contains(pStr, "://") {
				pStr = "http://" + pStr
			}
			u, err := url.Parse(pStr)
			if err != nil {
				return nil, fmt.Errorf("bad proxy %q: %w", pStr, err)
			}
			if u.Scheme == "socks5h" {
				u.Scheme = "socks5"
			}
			switch u.Scheme {
			case "http", "https", "socks5":
			default:
				return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
			}
			if o.user != "" {
				name, pass, _ := strings.Cut(o.user, ":")
				u.User = url.UserPassword(name, pass)
			}
			tr.Proxy = http.ProxyURL(u)
		}

		cl := &http.Client{Transport: tr, Timeout: t.timeout(f.o.timeout)}
		if !(o.follow || yes(t.Props["follow_redirects"])) {
			cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		}
		cls[i] = cl
	}

	u := strings.ReplaceAll(t.prop("urlformat", f.o.curlURL), "%host%", t.Host)
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "smokeping-slave-go/3.0")

	// 返回包裹着多个 Client 切片的 Prober 实例
	return &curlProber{cls: cls, req: req}, nil
}

// ---- dns
// 手搓极简 DNS 协议封包 (增加独立的 TXID 参数)
func buildDNSQuery(domain string, id uint16) []byte {
	buf := make([]byte, 12, 512)
	// 注入 Transaction ID
	buf[0], buf[1] = byte(id>>8), byte(id)
	buf[2], buf[3] = 0x01, 0x00 // Flags: Standard query, Recursion Desired
	buf[4], buf[5] = 0x00, 0x01 // QDCOUNT: 1
	// ANCOUNT, NSCOUNT, ARCOUNT 默认为 0

	// 编码域名 (如 "qq.com" -> 2 'q' 'q' 3 'c' 'o' 'm' 0)
	for _, part := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(part) == 0 {
			continue
		}
		buf = append(buf, byte(len(part)))
		buf = append(buf, part...)
	}
	buf = append(buf, 0)    // QNAME 终止符
	buf = append(buf, 0, 1) // QTYPE: A (1)
	buf = append(buf, 0, 1) // QCLASS: IN (1)
	return buf
}

type dnsProber struct {
	server  string
	query   []byte
	bufs    [][512]byte
	timeout time.Duration
}

func (f *factory) newDNS(t Target) Prober {
	name := t.prop("lookup", f.o.dnsName)
	server := t.prop("server", t.Host)
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), t.prop("port", "53"))
	}

	return &dnsProber{
		server:  server,
		query:   buildDNSQuery(name, 0),
		bufs:    make([][512]byte, t.Forks),
		timeout: t.timeout(f.o.timeout),
	}
}

func (p *dnsProber) Ping(forkIdx int) (time.Duration, error) {
	// 为每次并发请求生成绝对唯一的事务 ID (TXID)
	id := uint16(rand.Intn(65536))
	//req := buildDNSQuery(p.name, id)
	//var buf [512]byte
	buf := &p.bufs[forkIdx]
	req := buf[:len(p.query)]
	copy(req, p.query)
	req[0], req[1] = byte(id>>8), byte(id)

	start := time.Now()

	conn, err := net.DialTimeout("udp", p.server, p.timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	// 设定全局读写超时，防止由于死等导致协程泄漏
	_ = conn.SetDeadline(time.Now().Add(p.timeout))

	if _, err := conn.Write(req); err != nil {
		return 0, err
	}

	//buf := make([]byte, 512)
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			return 0, err
		}

		// ==== 核心防御：DNS 响应报文 4 重交叉校验 ====

		// 1. 长度校验：标准的 DNS 头部至少有 12 个字节，少于此长度视为脏数据
		if n < 12 {
			continue
		}

		// 2. 事务 ID (TXID) 校验：提取前 2 字节，必须与发送的 ID 完全一致
		// 若不一致，说明是以前因为超时而“迟到”的游离数据包，直接丢弃
		respID := uint16(buf[0])<<8 | uint16(buf[1])
		if respID != id {
			continue
		}

		// 3. 标志位校验：提取第 3 字节，检查首位的 QR (Query Response) 标志位是否为 1
		// 如果为 0，说明这是一个被错误反射回来的查询请求，并非真实响应
		if buf[2]&0x80 == 0 {
			continue
		}

		// 4. (可选) RCODE 校验：提取第 4 字节的后 4 位
		// rcode := buf[3] & 0x0F
		// 在网络测速场景下，只要服务器给出了明确的 DNS 格式答复（包含 0=正常, 3=NXDOMAIN 找不到域名, 5=拒绝等），
		// 都证明网络双向是畅通的，因此不建议因 rcode 非 0 而返回 error，除非你希望严格到连 NXDOMAIN 都算作丢包。

		return time.Since(start), nil
	}
}

func modeFor(forced string, t Target) string {
	// 【强制 Auto】：防呆设计，无视任何命令行的错误传递，保证按 Master 配置走
	switch {
	case strings.HasPrefix(t.Type, "FPing"):
		return "icmp"
	case t.Type == "TCPPing":
		return "tcp"
	case t.Type == "Curl":
		return "curl"
	case t.Type == "DNS" || t.Type == "AnotherDNS":
		return "dns"
	}
	return ""
}

// ---------------------------------------------------------------- tasks
func fnum(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'e', 10, 64) }

func probeRound(ctx context.Context, t Target, p Prober, once bool) (line string, ok bool) {
	//fks := atoi(t.prop("forks", "1"))
	//if fks < 1 {
	//	fks = 1
	//}
	//if fks > t.Pings {
	//	fks = t.Pings
	//}
	fks := t.Forks

	var mu sync.Mutex // 并发收集结果的数据锁
	rtts := make([]time.Duration, 0, t.Pings)
	var wg sync.WaitGroup

	// 计算各个并发协程需要分配的 Ping 次数
	basePings := t.Pings / fks
	remainder := t.Pings % fks

	// 获取超时时间作为发包间隔。如果未配置，默认使用 1 秒
	interval := t.timeout(1 * time.Second)
	if once {
		interval = 10 * time.Millisecond
	}

	for i := 0; i < fks; i++ {
		wg.Add(1)
		go func(forkIdx int) {
			defer wg.Done()

			pingsForThisFork := basePings
			if forkIdx < remainder {
				pingsForThisFork++ // 余数平摊到前面的队列中
			}

			// 使用 Ticker 保证发包节奏绝对平滑，不受 Ping 耗时漂移影响
			ticker := time.NewTicker(interval)
			defer ticker.Stop()

			// 执行专属队列的测速任务
			for j := 0; j < pingsForThisFork; j++ {
				if d, err := p.Ping(forkIdx); err == nil {
					mu.Lock()
					rtts = append(rtts, d)
					mu.Unlock()
				}

				// 如果这不是最后一次 Ping，则等待节拍器的下一个滴答
				if j < pingsForThisFork-1 {
					select {
					case <-ctx.Done(): // 上层传递了取消信号，安全退出
						return
					case <-ticker.C: // 严格等待 timeout 后放行下一次 Ping
					}
				}
			}
		}(i)
	}

	// 阻塞死等当前目标所有并发队列执行完毕
	wg.Wait()

	if ctx.Err() != nil {
		return "", false
	}

	// 1. 必须对成功的 RTT 数组进行从小到大排序
	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })

	// 2. 直接获取当前真实时间戳
	ts := time.Now().Unix()

	// 3. 计算中位数 (处理偶数情况)
	median := "U"
	if n := len(rtts); n > 0 {
		if n%2 != 0 {
			median = fnum(rtts[n/2])
		} else {
			median = fnum((rtts[n/2-1] + rtts[n/2]) / 2)
		}
	}

	var sb strings.Builder
	// 预分配合理的容量，彻底避免中途内存扩容
	//sb.Grow(64 + t.Pings*10)
	sb.Grow(len(t.Path) + 40 + t.Pings*17)

	// 4. 拼接基础字段
	//fmt.Fprintf(&sb, "%s\t%d\tU:%d:%s", t.Path, ts, t.Pings-len(rtts), median)
	sb.WriteString(t.Path)
	sb.WriteByte('\t')
	sb.WriteString(strconv.FormatInt(ts, 10))
	sb.WriteString("\tU:")
	sb.WriteString(strconv.Itoa(t.Pings - len(rtts)))
	sb.WriteByte(':')
	sb.WriteString(median)

	// 5. 拼接每次 Ping 的结果及丢包补位
	for i := 0; i < t.Pings; i++ {
		sb.WriteByte(':')
		if i < len(rtts) {
			sb.WriteString(fnum(rtts[i]))
		} else {
			sb.WriteByte('U') // 丢包占位
		}
	}

	return sb.String(), true
}

func runTask(ctx context.Context, t Target, p Prober, initialDelay time.Duration, once bool, out chan<- string) {
	// 使用传入的精确延迟
	if initialDelay > 0 && !once {
		timer := time.NewTimer(initialDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	// ticker 必须在第一轮之前创建：这样轮与轮的起点间隔恒为 step，
	// 第一轮自身的耗时不会再被额外叠加到第一个间隔上。
	// 每轮是串行的：上一轮结束后才会等下一个 tick；若某轮超时，错过的 tick 合并，下一轮立即开始。
	ticker := time.NewTicker(time.Duration(t.Step) * time.Second)
	defer ticker.Stop()

	for {
		line, ok := probeRound(ctx, t, p, once)
		if !ok {
			return
		}
		//out <- line
		select {
		case out <- line:
		default:
			log.Printf("out channel is full! dropping data: %s", line)
		}
		if once {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ---------------------------------------------------------------- submitter
// 唯一与 master 通信、唯一持有缓冲区和缓存文件的协程（无锁）。
// master 不可用时数据留在 buf（超过 maxLines 丢最旧的）并镜像到缓存文件；
// 恢复后按 batch 行一批、从最旧的开始补发，批与批之间继续从 out 取数据，探测不会被卡住。
func submitter(c *Client, out <-chan string, every time.Duration, cachePath string, maxLines, batch int, dry bool, logOut bool) {
	var buf []string
	cached := false // 缓存文件存在
	dirty := false  // buf 与缓存文件不一致
	closed := false // out 已关闭（退出中）
	if batch < 1 {
		batch = 1000
	}

	push := func(l string) {
		buf = append(buf, l)
		dirty = true
		if over := len(buf) - maxLines; over > 0 { // 丢最旧：清引用 + 重切片，不搬移数据
			for i := 0; i < over; i++ {
				buf[i] = ""
			}
			buf = buf[over:]
		}
	}

	if enableCache && !dry {
		if buf = loadLines(cachePath); len(buf) > 0 {
			cached = true
			log.Printf("loaded %d cached result lines from %s", len(buf), cachePath)
			if over := len(buf) - maxLines; over > 0 {
				buf = buf[over:]
				dirty = true
			}
		}
	}

	drain := func() {
		for !closed {
			select {
			case l, ok := <-out:
				if !ok {
					closed = true
					return
				}
				push(l)
			default:
				return
			}
		}
	}

	flush := func() {
		if len(buf) == 0 {
			return
		}
		if dry {
			fmt.Println(strings.Join(buf, "\n"))
			buf = nil
			return
		}
		sent := 0
		for len(buf) > 0 {
			k := len(buf)
			if k > batch {
				k = batch
			}
			startReq := time.Now()
			cfg, err := c.Submit(strings.Join(buf[:k], "\n"))
			cost := time.Since(startReq)
			if err != nil {
				log.Printf("submit failed (%d lines pending, %d lines sent this round, cost: %.5fs): %v", len(buf), sent, cost.Seconds(), err)
				if enableCache && dirty {
					if e := saveLines(cachePath, buf); e != nil {
						log.Printf("cannot write cache: %v", e)
					} else {
						cached, dirty = true, false
					}
				}
				return
			}
			for i := 0; i < k; i++ {
				buf[i] = ""
			}
			buf = buf[k:]
			sent += k
			dirty = true

			if logOut {
				log.Printf("submit success (%d lines sent, %d lines pending, cost: %.5fs)", k, len(buf), cost.Seconds())
			}
			if cfg != nil {
				log.Printf("master config has changed; restart this program to apply it")
			}

			drain()
		}
		buf = nil
		//if logOut {
		//	log.Printf("submitted %d lines", sent)
		//}
		dirty = false
		if enableCache && cached {
			_ = saveLines(cachePath, nil)
			cached = false
		}
	}

	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case l, ok := <-out:
			if !ok {
				flush()
				return
			}
			push(l)
		case <-tick.C:
			flush()
			if closed {
				return
			}
		}
	}
}

// ---------------------------------------------------------------- main
func main() {
	var (
		masterURL     = flag.String("master-url", "", "e.g. http://master/smokeping.cgi")
		slaveName     = flag.String("slave", "", "slave name as configured on master")
		secret        = flag.String("secret", "", "shared secret")
		secretFile    = flag.String("secret-file", "", "file containing only the shared secret")
		tcpPort       = flag.String("tcp-port", "80", "default port for tcp mode")
		curlURL       = flag.String("curl-url", "http://%host%/", "default URL for curl mode")
		curlProxy     = flag.String("curl-proxy", "", "default proxy for curl mode")
		dnsName       = flag.String("dns-name", "example.com", "default name to look up in dns mode")
		interval      = flag.Duration("interval", 0, "force this round interval for all targets")
		timeout       = flag.Duration("timeout", 2*time.Second, "default per-ping timeout")
		flushEvery    = flag.Duration("flush-interval", 30*time.Second, "how often collected results are submitted to master")
		flushTimeout  = flag.Duration("flush-timeout", 10*time.Second, "submitted to master timeout")
		batch         = flag.Int("flush-batch", 1000, "max lines per submit request (catch-up after an outage)")
		maxCache      = flag.Int("cache-max-lines", 20000, "max buffered/cached result lines")
		cacheDir      = flag.String("cache-dir", "/etc/gfw/slave/", "directory for the offline data/config cache")
		once          = flag.Bool("once", false, "run a single round per target, submit and exit")
		dry           = flag.Bool("dry", false, "print results, do not submit or cache")
		logOut        = flag.Bool("log", false, "log successful submission messages")
		retryInterval = flag.Duration("retry-interval", 5*time.Second, "retry interval when fetching config fails at startup")
	)
	flag.BoolVar(&enableCache, "cache-enable", true, "save config and pending data cache to disk (in-memory cache is always active)")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(os.Stdout)
	if *secretFile != "" {
		b, err := os.ReadFile(*secretFile)
		if err != nil {
			log.Fatal(err)
		}
		*secret = strings.TrimSpace(string(b))
	}
	if *masterURL == "" || *slaveName == "" || *secret == "" {
		flag.Usage()
		os.Exit(2)
	}
	var cacheConfigDir, cacheDataDir string
	if enableCache {
		if *cacheDir == "" {
			log.Fatalf("cache dir name is empty")
		}
		if err := os.MkdirAll(*cacheDir, 0o755); err != nil {
			log.Fatalf("create cache dir err: %v", err)
		}
		cacheConfigDir = filepath.Join(*cacheDir, "config-"+*slaveName+".cache")
		cacheDataDir = filepath.Join(*cacheDir, "data-"+*slaveName+".cache")
	}

	c := &Client{
		URL: *masterURL, Slave: *slaveName, Secret: *secret, ConfigTime: "0",
		ConfigCache: cacheConfigDir,
		//HTTP:        &http.Client{Timeout: *flushTimeout},
		HTTP: &http.Client{
			Timeout: *flushTimeout,
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout: 3 * time.Second,
				IdleConnTimeout:     60 * time.Second,
			},
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var attempt int
	var cfg map[string]any
	for {
		var err error
		if cfg, err = c.Submit(""); err == nil && cfg != nil {
			break
		}
		if enableCache && attempt == 0 {
			var cacheErr error
			if cfg, cacheErr = c.LoadCachedConfig(); cacheErr == nil {
				log.Printf("using cached config")
				break
			}
		}
		attempt++

		log.Printf("cannot get config from master (attempt %d: %v), retrying in %v...", attempt, err, *retryInterval)
		timer := time.NewTimer(*retryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	//go func() { <-ctx.Done(); stop() }() // 第二次 Ctrl-C 直接强杀

	var failed atomic.Bool
	extracted := extractTargets(cfg, *slaveName)

	// ====== 核心改造：遍历探测目标，按需扫描是否需要开启 IPv4 / IPv6 ======
	needV4, needV6 := false, false
	for _, t := range extracted {
		if modeFor("auto", t) == "icmp" {
			if t.IsV6 {
				needV6 = true
			} else {
				needV4 = true
			}
		}
	}

	var router *icmpRouter
	// 只有在确定需要发 ICMP 探测时，才按需启动对应的协议栈监听
	if needV4 || needV6 {
		var err error
		router, err = newICMPRouter(needV4, needV6, func(e error) {
			log.Printf("FATAL: %v; shutting down gracefully, a supervisor (systemd...) should restart us", e)
			failed.Store(true)
			stop()
		})
		if err != nil {
			log.Printf("warning: ICMP init failed: %v", err)
		}
	}

	f := &factory{
		o:      opts{*tcpPort, *curlURL, *curlProxy, *dnsName, *timeout},
		router: router,
	}

	type task struct {
		t Target
		p Prober
	}
	var tasks []task
	capN := 16

	var maxHostLen, maxTaskLen int
	for _, t := range extracted {
		if len(t.Path) > maxTaskLen {
			maxTaskLen = len(t.Path)
		}
		if len(t.Host) > maxHostLen {
			maxHostLen = len(t.Host)
		}
	}
	var count int
	for _, t := range extracted {
		m := modeFor("auto", t) // 安全屏障：屏蔽外部干预
		if m == "" {
			continue
		}
		if *interval > 0 {
			t.Step = int(interval.Seconds())
		}
		if t.Step < 1 { // -interval < 1s 或配置异常时避免除零 / NewTicker(0) panic
			t.Step = 1
		}
		p, err := f.new(m, t)
		if err != nil {
			log.Printf("skip %s: %v", t.Path, err)
			continue
		}
		//var ext string
		ext := t.prop("timeout", "")
		if ext != "" {
			ext = "timeout=" + ext + " "
		}
		if m == "dns" {
			ext += "server=" + t.prop("server", t.Host)
		} else if m == "curl" {
			proxy := t.prop("proxy", f.o.curlProxy)
			if o := parseExtraArgs(t.prop("extraargs", "")); o.proxy != "" {
				proxy = o.proxy
			}
			if proxy == "" {
				proxy = "none"
			}
			ext += "proxy=" + proxy
		}
		count++
		maxCountLen := len(strconv.Itoa(len(extracted)))
		// %-*s 意味着它会按顺序消耗两个参数：第一个 int 是宽度，第二个 string 是要打印的内容
		log.Printf("task %*d %-*s host=%-*s probe=%-5s type=%-5s mode=%-4s pings=%d step=%ds forks=%s %s", maxCountLen, count,
			maxTaskLen, t.Path,
			maxHostLen, t.Host,
			t.Probe, t.Type, m, t.Pings, t.Step, t.prop("forks", "1"), ext)
		//log.Printf("task %-16s host=%-16s probe=%-6s type=%-6s mode=%-5s pings=%d step=%ds forks=%s",	t.Path, t.Host, t.Probe, t.Type, m, t.Pings, t.Step, t.prop("forks", "1"))
		//fmt.Println(t)
		tasks = append(tasks, task{t, p})
		capN += int(c.HTTP.Timeout/(time.Duration(t.Step)*time.Second)) + 2
	}
	if len(tasks) == 0 {
		log.Fatal("no runnable tasks")
	}

	out := make(chan string, capN)
	done := make(chan struct{})
	go func() {
		submitter(c, out, *flushEvery, cacheDataDir, *maxCache, *batch, *dry, *logOut)
		close(done)
	}()

	var wg sync.WaitGroup
	totalTasks := len(tasks) // 获取需要执行的总任务数

	for i, k := range tasks {
		wg.Add(1)

		// ==== 核心均分算法 ====
		// 公式：当前任务的起始延迟 = (当前索引 i) * (该任务的周期 Step) / (总任务数)
		// 例如：1000个任务，Step 为 60s。
		// 第 0 个任务延迟 0s，第 1 个任务延迟 60ms，第 999 个任务延迟 59.94s。
		var delay time.Duration
		if totalTasks > 0 {
			stepDuration := time.Duration(k.t.Step) * time.Second
			delay = time.Duration(i) * stepDuration / time.Duration(totalTasks)
		}

		// 将计算好的精确 delay 传入协程
		go func(k task, d time.Duration) {
			defer wg.Done()
			runTask(ctx, k.t, k.p, d, *once, out)
		}(k, delay)
	}
	wg.Wait()
	if ctx.Err() != nil {
		fmt.Print("\n")
	}
	if router != nil {
		router.Close()
	}
	close(out)
	<-done
	if failed.Load() {
		os.Exit(1)
	}
}
