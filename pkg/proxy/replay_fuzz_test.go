package proxy

import (
	"strings"
	"testing"

	"github.com/omakasekim/Pyx/pkg/gatekeeper"
)

// Replaying work that succeeded must give exactly the state Pyx assumed while
// forwarding it, and replaying any failure must not panic.
func FuzzReplay(f *testing.F) {
	for _, s := range []string{
		"SET lock_timeout = '2s'\nROLLBACK",
		"BEGIN\nSET LOCAL lock_timeout = '1s'\nSAVEPOINT a\nROLLBACK TO a\nCOMMIT",
		"SET lock_timeout = '2s'; COMMIT; RESET lock_timeout",
		"START TRANSACTION\nSELECT set_config('lock_timeout', '3s', true)\nCOMMIT AND CHAIN",
		";;",
		"",
	} {
		f.Add(s, false, 1)
		f.Add(s, true, 0)
	}
	f.Fuzz(func(t *testing.T, script string, simple bool, failAt int) {
		q := &pendingQuery{}
		want := gatekeeper.NewSessionState()
		if simple {
			q.segs = []segment{{simple: true, sql: script}}
			want.ApplySQL(script)
		} else {
			for _, part := range strings.Split(script, "\n") {
				q.segs = append(q.segs, segment{sql: part})
				want.ApplyPipelineStatement(part)
			}
			want.EndPipeline()
		}
		got := gatekeeper.NewSessionState()
		replay(got, q)
		if !got.Equal(want) {
			t.Fatalf("replay without failure diverged:\n got %+v\nwant %+v", got, want)
		}
		if failAt < 0 {
			failAt = -failAt
		}
		q.failed, q.failAt = true, failAt%(len(q.segs)+len(script)+2)
		replay(gatekeeper.NewSessionState(), q)
	})
}
