package proxy

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/omakasekim/Pyx/pkg/protocol"
)

// stmtBackend keeps prepared statements as PostgreSQL does: a Parse of a name
// in use fails, and after an error every message up to Sync is skipped. A
// statement starting with BAD fails, after a pause so that later messages are
// already on their way. Executed texts go to ran.
func stmtBackend(ran chan<- string) func(c net.Conn, r *bufio.Reader) {
	return func(c net.Conn, r *bufio.Reader) {
		if writeAuthOkReady(c) != nil {
			return
		}
		stmts, portals, skip := map[string]string{}, map[string]string{}, false
		run := func(sql string) *protocol.Packet {
			if strings.HasPrefix(sql, "BAD") {
				time.Sleep(50 * time.Millisecond)
				return protocol.BuildErrorResponse("ERROR", "42601", "syntax error", "")
			}
			ran <- sql
			return protocol.BuildCommandComplete("OK")
		}
		for {
			p, err := protocol.ReadPacket(r)
			if err != nil {
				return
			}
			var out []*protocol.Packet
			switch {
			case p.Type == protocol.MsgSync:
				skip = false
				out = append(out, protocol.BuildReadyForQuery(protocol.TxIdle))
			case skip:
			case p.Type == protocol.MsgQuery:
				q, _ := p.ExtractQuery()
				out = append(out, run(q), protocol.BuildReadyForQuery(protocol.TxIdle))
			case p.Type == protocol.MsgParse:
				name, q, _, _ := p.ExtractParse()
				if _, dup := stmts[name]; dup && name != "" {
					skip = true
					out = append(out, protocol.BuildErrorResponse("ERROR", "42P05", "prepared statement already exists", ""))
				} else {
					stmts[name] = q
					out = append(out, protocol.BuildParseComplete())
				}
			case p.Type == protocol.MsgClose:
				if kind, name, _ := p.ExtractClose(); kind == 'S' {
					delete(stmts, name)
				}
				out = append(out, protocol.BuildCloseComplete())
			case p.Type == protocol.MsgBind:
				portal, name, _ := p.ExtractBind()
				portals[portal] = stmts[name]
				out = append(out, protocol.BuildBindComplete())
			case p.Type == protocol.MsgExecute:
				portal, _, _ := p.ExtractExecute()
				out = append(out, run(portals[portal]))
				skip = out[len(out)-1].Type == protocol.BackendErrorResponse
			}
			for _, o := range out {
				if _, err := o.WriteTo(c); err != nil {
					return
				}
			}
		}
	}
}

func TestProxyChecksTheStatementTheServerHas(t *testing.T) {
	const ddl = "ALTER TABLE users ADD COLUMN x int"
	parse, bind, exec, sync := protocol.BuildParsePacket, protocol.BuildBindPacket, protocol.BuildExecutePacket, protocol.BuildSyncPacket
	q := protocol.BuildQueryPacket
	type step struct {
		pkts  []*protocol.Packet
		ready int
	}
	for _, c := range []struct {
		name  string
		steps []step
	}{
		{"rejected Parse of a name in use", []step{
			{[]*protocol.Packet{q("SET lock_timeout = '2s'"), parse("s", ddl), sync()}, 2},
			{[]*protocol.Packet{parse("s", "SELECT 1"), sync()}, 1},
			{[]*protocol.Packet{q("SET lock_timeout = 0"), bind("", "s"), exec("", 0), sync()}, 2},
		}},
		{"skipped Close", []step{
			{[]*protocol.Packet{q("SET lock_timeout = '2s'"), parse("s", ddl), sync()}, 2},
			{[]*protocol.Packet{parse("", "BAD"), bind("", ""), exec("", 0), protocol.BuildClosePacket('S', "s"), sync()}, 1},
			{[]*protocol.Packet{q("SET lock_timeout = 0"), bind("", "s"), exec("", 0), sync()}, 2},
		}},
		{"statement replaced after the Bind", []step{
			{[]*protocol.Packet{q("SET lock_timeout = '2s'"),
				parse("", ddl), bind("p", ""), parse("", "SET lock_timeout = 0"), bind("", ""), exec("", 0), exec("p", 0), sync()}, 2},
		}},
		{"SET that fails behind the client's back", []step{
			{[]*protocol.Packet{q("BAD; SET lock_timeout = '2s'"), q(ddl)}, 2},
		}},
		{"prepared SET that fails behind the client's back", []step{
			{append(append(execute("", "BAD"), execute("", "SET lock_timeout = '2s'")...), append([]*protocol.Packet{sync()}, append(execute("", ddl), sync())...)...), 2},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ran := make(chan string, 32)
			srv, stop := startTestProxy(t, Config{TargetAddr: scriptedBackend(t, stmtBackend(ran)), StrictMode: true})
			defer stop()
			client := dialAndHandshake(t, srv.Addr().String(), nil)
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(10 * time.Second))
			last := ""
			for _, s := range c.steps {
				writeAll(t, client, s.pkts...)
				for i := 0; i < s.ready; i++ {
					last = ""
					for _, p := range readUntilReady(t, client) {
						if f, err := protocol.ParseErrorResponse(p); err == nil && p.Type == protocol.BackendErrorResponse {
							last = f.Code
						}
					}
				}
			}
			if last != "55P03" {
				t.Errorf("DDL without a timeout answered %q, want 55P03", last)
			}
			for len(ran) > 0 {
				if sql := <-ran; sql == ddl {
					t.Errorf("the server ran %q without a lock_timeout", sql)
				}
			}
		})
	}
}
