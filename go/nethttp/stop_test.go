package nethttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keelie "github.com/apiable/keelie-sdk/go"
	tk "github.com/apiable/keelie-sdk/go/internal/testkit"
	"github.com/apiable/keelie-sdk/go/nethttp"
)

// A caller with nothing left to spend is refused inside the Provider's process.

const (
	billing = "https://portal.example.test/billing"
	hour    = time.Hour // an interval that never ends in a test
)

// ledger is keelie's ledger for the Consumers of one Provider, served without a
// network. A balance that is not there is no limit.
type ledger struct {
	mu        sync.Mutex
	balance   map[string]int
	clients   map[string]string
	limitedBy string
	checks    [][]map[string]string
	reports   int
	onReport  func()
	down      bool
	// old is a keelie from before the stop: 404 to a check, and no standings in a report.
	old bool
}

func newLedger() *ledger {
	return &ledger{
		balance:   map[string]int{"sub-1": 30},
		clients:   map[string]string{"client-1": "sub-1", "client-2": "sub-1"},
		limitedBy: "credits",
		onReport:  func() {},
	}
}

func (l *ledger) Send(_ context.Context, _, path string, _ http.Header, body []byte) (*http.Response, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down {
		return nil, io.ErrUnexpectedEOF
	}
	var sent struct {
		Callers []map[string]string
		Events  []map[string]string
	}
	if err := json.Unmarshal(body, &sent); err != nil {
		panic(err)
	}
	var named []string
	switch path {
	case keelie.StandingsPath:
		l.checks = append(l.checks, sent.Callers)
		if l.old {
			return tk.JSON(404, nil), nil
		}
		for _, c := range sent.Callers {
			named = append(named, c["client_id"])
		}
	case keelie.UsagePath:
		l.reports++
		l.onReport()
		for _, event := range sent.Events {
			named = append(named, event["client_id"])
			subscription := l.clients[event["client_id"]]
			if _, limited := l.balance[subscription]; limited {
				l.balance[subscription] -= must(strconv.Atoi(event["credits"]))
			}
		}
		if l.old {
			return tk.JSON(200, map[string]any{"accepted": len(named), "duplicates": 0}), nil
		}
	default:
		panic(path)
	}
	slices.Sort(named)
	standings := []any{}
	for _, name := range slices.Compact(named) {
		subscription, known := l.clients[name]
		if !known {
			continue
		}
		standing := map[string]any{"client_id": name, "consumer_id": nil, "subscription_id": subscription, "credits_left": nil, "limited_by": nil}
		if left, limited := l.balance[subscription]; limited {
			standing["credits_left"] = strconv.Itoa(max(left, 0))
			standing["limited_by"] = l.limitedBy
		}
		standings = append(standings, standing)
	}
	return tk.JSON(200, map[string]any{"standings": standings}), nil
}

// set changes the ledger under its lock.
func (l *ledger) set(change func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	change()
}

func (l *ledger) seen() (checks, reports int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.checks), l.reports
}

func reporterFor(t *testing.T, l *ledger, interval time.Duration) *keelie.UsageReporter {
	t.Helper()
	reporter := must(keelie.NewUsageReporter(l, &keelie.UsageReporterOptions{FlushInterval: interval}))
	t.Cleanup(func() { reporter.Close(context.Background()) })
	return reporter
}

// stopAPI is the Provider's API behind the guard. Each call that runs is
// reported, at its end.
type stopAPI struct {
	handler http.Handler
	token   string
	served  atomic.Int32
}

func newStopAPI(t *testing.T, reporter *keelie.UsageReporter, options ...nethttp.GuardOption) *stopAPI {
	api := &stopAPI{token: pair.Sign(map[string]any{"azp": "client-1"}, nil)}
	guard := must(nethttp.TokenGuard(verifier(t, tk.Resource), metadata(t, tk.Resource), options...))
	api.handler = guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.served.Add(1)
		claims, _ := nethttp.ClaimsFrom(r)
		reporter.Record(keelie.Event{ClientID: claims.AZP, CapabilityKey: "GET /v1/sun", Credits: "10", ConsumerID: claims.ConsumerID})
		writeJSON(w, 200, map[string]any{})
	}))
	return api
}

func (a *stopAPI) call() *httptest.ResponseRecorder {
	return do(a.handler, "GET", "/v1/sun", "Bearer "+a.token)
}

func (a *stopAPI) want(t *testing.T, status int) {
	t.Helper()
	if got := a.call().Code; got != status {
		t.Fatalf("status %d, want %d", got, status)
	}
}

func eventually(t *testing.T, condition func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if condition() {
			return
		}
	}
	t.Fatal("the condition never became true")
}

// met makes the first call, and waits for keelie's answer to the check it starts.
func (a *stopAPI) met(t *testing.T, l *ledger) {
	t.Helper()
	before, _ := l.seen()
	a.want(t, 200)
	eventually(t, func() bool { checks, _ := l.seen(); return checks > before })
	time.Sleep(20 * time.Millisecond)
}

func TestABurstStopsAtZeroWithNoReportBetween(t *testing.T) {
	l := newLedger()
	l.balance["sub-1"] = 100
	reporter := reporterFor(t, l, hour)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	api.met(t, l)

	passed := 0
	for range 50 {
		if api.call().Code == 200 {
			passed++
		}
	}
	if passed != 9 {
		t.Fatalf("%d calls passed, want 9", passed)
	}
	// The call that took the last credits is reported at once, for the top-up to start.
	eventually(t, func() bool { _, reports := l.seen(); return reports == 1 })
	l.set(func() {
		if l.balance["sub-1"] != 0 {
			t.Errorf("balance %d, want 0", l.balance["sub-1"])
		}
	})
}

func TestTheRefusalSaysWhyAndWhereToPay(t *testing.T) {
	for limitedBy, detail := range map[string]string{
		"credits":               "There are no credits left. Buy credits, then try again.",
		"spend_limit":           "The usage limit of this month is reached. Raise the limit, or wait for the next month.",
		"subscription_inactive": "The subscription is not active.",
	} {
		t.Run(limitedBy, func(t *testing.T) {
			l := newLedger()
			l.balance["sub-1"], l.limitedBy = 0, limitedBy
			reporter := reporterFor(t, l, hour)
			api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
			api.met(t, l)

			refused := api.call()
			if refused.Code != 402 || refused.Header().Get("Content-Type") != "application/problem+json" ||
				refused.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%d %v", refused.Code, refused.Header())
			}
			want := fmt.Sprintf(`{"title":"Payment required","status":402,"detail":%q,"reason":%q,"billing_url":%q}`, detail, limitedBy, billing)
			if got := refused.Body.String(); got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
			head := do(api.handler, "HEAD", "/v1/sun", "Bearer "+api.token)
			if head.Code != 402 || head.Body.Len() != 0 || api.served.Load() != 1 {
				t.Fatalf("HEAD: %d, %d bytes, %d served", head.Code, head.Body.Len(), api.served.Load())
			}
		})
	}
}

func TestARevokedCredentialGetsTheAnswerOfABadToken(t *testing.T) {
	l := newLedger()
	l.balance["sub-1"], l.limitedBy = 0, "credential_revoked"
	reporter := reporterFor(t, l, hour)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, ""))
	api.met(t, l)

	revoked, bad := api.call(), do(api.handler, "GET", "/v1/sun", "Bearer not-a-token")
	if revoked.Code != 401 || revoked.Body.Len() != 0 ||
		revoked.Header().Get("WWW-Authenticate") != bad.Header().Get("WWW-Authenticate") {
		t.Fatalf("%d %v, want as %v", revoked.Code, revoked.Header(), bad.Header())
	}
}

func TestATopUpLetsTheCallerBackIn(t *testing.T) {
	l := newLedger()
	l.balance["sub-1"] = 0
	reporter := reporterFor(t, l, 50*time.Millisecond)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	api.met(t, l)
	eventually(t, func() bool { _, reports := l.seen(); return reports == 1 })
	api.want(t, 402)

	l.set(func() { l.balance["sub-1"] = 100 })
	before, _ := l.seen()
	// keelie is asked at each interval, with no call in between.
	eventually(t, func() bool { checks, _ := l.seen(); return checks > before })
	time.Sleep(20 * time.Millisecond)
	api.want(t, 200)
}

func TestAnOutageNeverStopsACallerThatWasNotStopped(t *testing.T) {
	l := newLedger()
	l.down = true
	reporter := reporterFor(t, l, 20*time.Millisecond)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	for range 10 {
		api.want(t, 200)
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAnOlderKeelieStopsNobodyAndStillGetsFullBatches(t *testing.T) {
	var log syncBuffer
	keelie.SetLogger(slog.New(slog.NewTextHandler(&log, nil)))
	defer keelie.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	l := newLedger()
	l.old = true
	reporter := reporterFor(t, l, hour)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	api.met(t, l)
	for range 60 {
		api.want(t, 200)
	}
	// 50 events fill a batch. The failed check does not hold it back until the interval.
	eventually(t, func() bool { _, reports := l.seen(); return reports >= 1 })
	if got := strings.Count(log.String(), "apiable.standings_not_read callers=1 status=404"); got != 1 {
		t.Fatalf("%d lines, want 1:\n%s", got, log.String())
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestACallerWithNoLimitIsNeverStopped(t *testing.T) {
	l := newLedger()
	delete(l.balance, "sub-1")
	reporter := reporterFor(t, l, 20*time.Millisecond)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	for range 30 {
		api.want(t, 200)
		time.Sleep(3 * time.Millisecond)
	}
}

func TestAGuardWithNoReporterStopsNobody(t *testing.T) {
	l := newLedger()
	l.balance["sub-1"] = 0
	api := newStopAPI(t, reporterFor(t, l, hour))
	for range 3 {
		api.want(t, 200)
	}
}

func TestNewCallersAreAskedAboutAtOnceAndTogether(t *testing.T) {
	l := newLedger()
	delete(l.balance, "sub-1")
	tokens := make([]string, 40)
	for n := range tokens {
		name := fmt.Sprint("client-", n)
		l.clients[name] = "sub-1"
		tokens[n] = pair.Sign(map[string]any{"azp": name}, nil)
	}
	reporter := reporterFor(t, l, hour)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	for _, api.token = range tokens {
		api.want(t, 200)
	}
	eventually(t, func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return len(slices.Concat(l.checks...)) == 40
	})
	if checks, _ := l.seen(); checks > 4 {
		t.Fatalf("%d checks", checks)
	}
}

func TestABusyProcessStillAsksAboutItsStoppedCallers(t *testing.T) {
	l := newLedger()
	l.clients["busy"] = "sub-2"
	l.balance["sub-1"] = 0
	reporter := reporterFor(t, l, 50*time.Millisecond)
	// Another caller's event comes in during every report, so the buffer is never empty.
	l.onReport = func() {
		reporter.Record(keelie.Event{ClientID: "busy", CapabilityKey: "GET /moon", Credits: "10"})
	}
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	api.met(t, l)
	eventually(t, func() bool { _, reports := l.seen(); return reports >= 3 })
	api.want(t, 402)

	l.set(func() { l.balance["sub-1"] = 100 })
	time.Sleep(200 * time.Millisecond)
	api.want(t, 200)
	// One report for each interval, and not one for each event.
	if _, reports := l.seen(); reports >= 20 {
		t.Fatalf("%d reports", reports)
	}
}

func TestATokenForAPersonAsksWithItsConsumer(t *testing.T) {
	l := newLedger()
	reporter := reporterFor(t, l, hour)
	api := newStopAPI(t, reporter, nethttp.WithStop(reporter, billing))
	api.token = pair.Sign(map[string]any{"azp": "client-1", "consumer_id": tk.Consumer}, nil)
	api.met(t, l)
	l.set(func() {
		if got := fmt.Sprint(l.checks); got != fmt.Sprintf("[[map[client_id:client-1 consumer_id:%s]]]", tk.Consumer) {
			t.Errorf("checks %s", got)
		}
	})
}

func TestMCPRefusesAToolCallAndPassesTheRest(t *testing.T) {
	l := newLedger()
	l.balance["sub-1"] = 0
	guard := must(nethttp.MCPGuard(nethttp.MCPGuardOptions{
		Verifier:   verifier(t, tk.Resource),
		Metadata:   metadata(t, tk.Resource),
		Tools:      map[string]string{"get_order": "orders:read", "admin": "admin"},
		Reporter:   reporterFor(t, l, hour),
		BillingURL: billing,
	}))
	handler := guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	token := pair.Sign(map[string]any{"azp": "client-1"}, nil)
	post := func(method, tool string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":%q,"params":{"name":%q}}`, method, tool)
		req := httptest.NewRequest("POST", "/v1", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	if got := post("tools/list", "").Code; got != 202 {
		t.Fatalf("status %d", got)
	}
	eventually(t, func() bool { checks, _ := l.seen(); return checks == 1 })
	time.Sleep(20 * time.Millisecond)

	refused := post("tools/call", "get_order")
	want := `{"jsonrpc":"2.0","id":7,"error":{"code":-31002,"message":"There are no credits left. Buy credits, then try again.",` +
		`"data":{"reason":"credits","billing_url":"` + billing + `"}}}`
	if refused.Code != 402 || refused.Body.String() != want {
		t.Fatalf("%d %s", refused.Code, refused.Body.String())
	}
	if got := post("tools/list", "").Code; got != 202 {
		t.Fatalf("status %d", got)
	}
	// The scope comes first: credits do not help a caller that may not use the tool.
	if got := post("tools/call", "admin").Body.String(); !strings.Contains(got, `"code":-31001`) {
		t.Fatal(got)
	}
}
