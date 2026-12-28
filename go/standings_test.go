package keelie

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

var (
	one   = caller{clientID: "client-1"}
	two   = caller{clientID: "client-2"}
	start = time.Now()
	ten   = credits(10_000_000)
)

// at is a time this many seconds into a test.
func at(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }

// answerOf is keelie's answer with one standing. left is JSON.
func answerOf(left, client, subscription, by string) []byte {
	return fmt.Appendf(nil, `{"standings":[{"client_id":%q,"consumer_id":null,"subscription_id":%q,"credits_left":%s,"limited_by":%q}]}`,
		client, subscription, left, by)
}

func wantStopped(t *testing.T, s *standings, c caller, second int, reason StopReason, askNow bool) {
	t.Helper()
	if got, ask := s.stopped(c, at(second)); got != reason || ask != askNow {
		t.Fatalf("stopped = %q, %t; want %q, %t", got, ask, reason, askNow)
	}
}

func wantAsks(t *testing.T, s *standings, second int, refused bool, want ...caller) {
	t.Helper()
	if got := s.toAsk(at(second), refused); !slices.Equal(got, want) {
		t.Fatalf("toAsk = %v, want %v", got, want)
	}
}

func TestTheAnswerDoesNotGiveBackWhatKeelieHasNotSeen(t *testing.T) {
	s := newStandings(maxCallers)
	s.stopped(one, at(0))
	for range 3 {
		s.spend(one, ten, at(0))
	}
	// keelie has the first event only.
	s.settle(one, ten)
	s.read(answerOf(`"20"`, "client-1", "sub-1", "credits"), at(1), nil)
	wantStopped(t, s, one, 1, StopCredits, false)

	s.settle(one, 2*ten)
	s.read(answerOf(`"0.000001"`, "client-1", "sub-1", "credits"), at(2), nil)
	wantStopped(t, s, one, 2, "", false)
}

func bothRead(s *standings) {
	for _, c := range []caller{one, two} {
		s.stopped(c, at(0))
		s.read(answerOf(`"20"`, c.clientID, "sub-1", "credits"), at(0), []caller{c})
	}
}

func TestCallersOfOneSubscriptionShareItsCredits(t *testing.T) {
	s := newStandings(maxCallers)
	bothRead(s)
	if s.spend(one, ten, at(0)) {
		t.Fatal("half of the credits emptied the balance")
	}
	if !s.spend(two, ten, at(0)) {
		t.Fatal("the last credits did not empty the balance")
	}
	wantStopped(t, s, one, 0, StopCredits, false)
	wantStopped(t, s, two, 0, StopCredits, false)
	// A second subscription has its own. keelie does not have the 10 of this caller yet.
	s.read(answerOf(`"15"`, "client-2", "sub-2", "credits"), at(0), nil)
	wantStopped(t, s, one, 0, StopCredits, false)
	wantStopped(t, s, two, 0, "", false)
}

func TestARevokedCredentialDoesNotStopTheOthers(t *testing.T) {
	s := newStandings(maxCallers)
	bothRead(s)
	s.read(answerOf(`"0"`, "client-1", "sub-1", "credential_revoked"), at(0), nil)
	wantStopped(t, s, one, 0, StopCredentialRevoked, false)
	wantStopped(t, s, two, 0, "", false)
}

func TestAStopEndsWhenKeelieNoLongerAnswers(t *testing.T) {
	s := newStandings(maxCallers)
	s.stopped(one, at(0))
	s.read(answerOf(`"0"`, "client-1", "sub-1", "credits"), at(0), []caller{one})
	wantStopped(t, s, one, 60, StopCredits, false)
	// The call passes, and keelie is asked at once.
	wantStopped(t, s, one, 61, "", true)
}

func TestWhoIsAskedAbout(t *testing.T) {
	s := newStandings(maxCallers)
	wantStopped(t, s, one, 0, "", true)
	wantStopped(t, s, one, 0, "", false)
	wantAsks(t, s, 0, false, one)

	s.read(answerOf(`"5"`, "client-1", "sub-1", "credits"), at(0), []caller{one})
	wantAsks(t, s, 0, true)
	// An old standing, on a call.
	s.stopped(one, at(31))
	wantAsks(t, s, 31, false, one)

	s.read(answerOf(`"0"`, "client-1", "sub-1", "credits"), at(40), []caller{one})
	wantAsks(t, s, 40, false)
	wantAsks(t, s, 40, true, one)
	// Nobody calls any more.
	wantAsks(t, s, 40+3600, true)
}

func TestACallerKeelieDoesNotKnowPasses(t *testing.T) {
	s := newStandings(maxCallers)
	s.stopped(one, at(0))
	s.read(answerOf(`"0"`, "client-1", "sub-1", "credits"), at(0), []caller{one})
	s.read([]byte(`{"standings":[]}`), at(1), []caller{one})
	wantStopped(t, s, one, 1, "", false)
}

func TestAnAnswerThatIsNotAStandingStopsNobody(t *testing.T) {
	for _, answer := range []string{
		``, `null`, `[]`, `{}`, `{"standings":null}`, `{"standings":[null,3,{},{"client_id":3}]}`,
		string(answerOf(`"NaN"`, "client-1", "sub-1", "credits")),
		string(answerOf(`"many"`, "client-1", "sub-1", "credits")),
		string(answerOf(`0`, "client-1", "sub-1", "credits")),
	} {
		s := newStandings(maxCallers)
		s.stopped(one, at(0))
		s.read([]byte(answer), at(0), nil)
		if reason, _ := s.stopped(one, at(0)); reason != "" {
			t.Errorf("%s: stopped with %q", answer, reason)
		}
	}
}

func TestTheNumberOfCallersHeldIsBounded(t *testing.T) {
	s := newStandings(3)
	for n := range 10 {
		c := caller{clientID: fmt.Sprint("client-", n)}
		s.stopped(c, at(n))
		s.read(answerOf(`"5"`, c.clientID, fmt.Sprint("sub-", n), "credits"), at(n), []caller{c})
	}
	if len(s.callers) != 3 || s.order.Len() != 3 || len(s.accounts) != 3 || len(s.asks) != 0 {
		t.Fatalf("%d callers, %d in order, %d accounts, %d asks", len(s.callers), s.order.Len(), len(s.accounts), len(s.asks))
	}
	wantStopped(t, s, caller{clientID: "client-9"}, 10, "", false)
}

func TestCreditsAreReadToSixPlacesAndNeverOverflow(t *testing.T) {
	for text, want := range map[string]credits{
		"0": 0, "12.5": 12_500_000, "0.000001": 1, "-3": -3_000_000, "007.1234567": 7_123_456,
		"1000000000": 1_000_000_000_000_000, "99999999999999999999999": creditsLimit,
	} {
		if got, ok := parseCredits(text); !ok || got != want {
			t.Errorf("parseCredits(%q) = %d, %t; want %d", text, got, ok, want)
		}
	}
	s := newStandings(maxCallers)
	s.stopped(one, at(0))
	s.read(answerOf(`"99999999999999999999999"`, "client-1", "sub-1", "credits"), at(0), nil)
	for range 5000 {
		s.spend(one, 1_000_000_000_000_000, at(0))
	}
	wantStopped(t, s, one, 0, StopCredits, false)
}
