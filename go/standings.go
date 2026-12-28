package keelie

// How much each caller may still spend, counted down inside your own process.
//
// keelie tells the SDK the credits each caller has left. It answers so to every
// usage report, and to a check of the callers it names. The SDK takes off the
// cost of each call your app records, and refuses the next call when nothing is
// left. keelie is never asked while a request waits.
//
// A caller is a client_id, with the consumer_id of a token for a person.
// Callers of one subscription share its credits.
//
// What this does not promise:
//
//   - A caller the process has not seen passes until keelie answers the first
//     check. That takes one round trip, and it is so in each process.
//   - A call is counted when your app records it, at its end. Calls that start
//     together all pass.
//   - Other processes spend the same credits. They are taken off with the next
//     answer of keelie, at most one report interval later.
//   - When keelie has not answered for stopFor, a stop ends. A lost answer must
//     not refuse a Consumer who has paid. The token's own expiry is then the
//     bound.

import (
	"container/list"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// StopReason says why a call must be refused. "" is no reason: the call may run.
type StopReason string

// The reasons of [UsageReporter.Stopped].
const (
	// StopCredits: the balance is used up.
	StopCredits StopReason = "credits"
	// StopSpendLimit: the spend limit of this month is reached.
	StopSpendLimit StopReason = "spend_limit"
	// StopSubscriptionInactive: the subscription is canceled, suspended or not paid.
	StopSubscriptionInactive StopReason = "subscription_inactive"
	// StopCredentialRevoked: the credential is revoked.
	StopCredentialRevoked StopReason = "credential_revoked"
)

const (
	// A stop ends this long after keelie's last answer.
	stopFor = 60 * time.Second
	// A caller whose standing is older is read again when it calls. A caller
	// whose use is reported never gets there: each report brings its standing.
	staleAfter = 30 * time.Second
	// A stopped caller is read at each interval, so a top-up lets it back in
	// within seconds. After this long without a call, it is not.
	forgetAfter = time.Hour
	// The most callers held. The one that has not called for longest goes first.
	maxCallers = 10_000
)

// caller is a client_id, and the consumer_id or "".
type caller struct{ clientID, consumerID string }

// credits are millionths of a credit: keelie keeps six places.
type credits int64

// creditsLimit bounds every sum, so that none of them overflows.
const creditsLimit credits = 4_000_000_000_000_000_000

func (c credits) plus(other credits) credits {
	return max(min(c+other, creditsLimit), -creditsLimit)
}

// account is the credits that the callers of one subscription share.
type account struct {
	callers map[*known]struct{}
	limited bool // false is no limit, or not known yet
	left    credits
	reason  StopReason
	// subscription is the id keelie gave. "" until its first answer.
	subscription string
}

type known struct {
	caller   caller
	account  *account
	calledAt time.Time
	// readAt is when keelie last answered for this caller. Zero before the first answer.
	readAt  time.Time
	stopped StopReason
	// unreported is the credits recorded here that keelie has not taken yet.
	unreported credits
}

func (k *known) reason() StopReason {
	if k.stopped != "" {
		return k.stopped
	}
	if k.account.limited && k.account.left <= 0 {
		return k.account.reason
	}
	return ""
}

// standings are the callers of this process. It is safe for concurrent use, and
// does no I/O.
type standings struct {
	max int

	mu sync.Mutex
	// order holds a *known for each caller, the one that called last at the back.
	order    *list.List
	callers  map[caller]*list.Element
	accounts map[string]*account
	asks     map[caller]struct{}
}

func newStandings(maxCallers int) *standings {
	return &standings{
		max:      maxCallers,
		order:    list.New(),
		callers:  map[caller]*list.Element{},
		accounts: map[string]*account{},
		asks:     map[caller]struct{}{},
	}
}

// stopped is why a call of c is refused now, or "". And whether to ask keelie
// at once: for a caller this process sees for the first time, and for a stop
// that is too old.
func (s *standings) stopped(c caller, now time.Time) (reason StopReason, askNow bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	element, ok := s.callers[c]
	if !ok {
		s.add(c, now)
		s.asks[c] = struct{}{}
		return "", true
	}
	k := element.Value.(*known)
	k.calledAt = now
	s.order.MoveToBack(element)
	if k.readAt.IsZero() {
		_, asked := s.asks[c]
		s.asks[c] = struct{}{}
		return "", !asked
	}
	age := now.Sub(k.readAt)
	if age > staleAfter {
		s.asks[c] = struct{}{}
	}
	reason = k.reason()
	if age > stopFor {
		// The stop has ended. If it still holds, the caller must not get a whole interval.
		return "", reason != ""
	}
	return reason, false
}

// spend takes the cost of a call off. It is true when that leaves nothing, for the first time.
func (s *standings) spend(c caller, cost credits, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.find(c)
	if k == nil {
		k = s.add(c, now)
	}
	k.unreported = k.unreported.plus(cost)
	if !k.account.limited || cost <= 0 {
		return false
	}
	before := k.account.left
	k.account.left = before.plus(-cost)
	return before > 0 && k.account.left <= 0
}

// settle says that keelie has the event, or never will. The cost stays taken
// off until the next answer.
func (s *standings) settle(c caller, cost credits) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := s.find(c); k != nil {
		k.unreported = max(k.unreported-cost, 0)
	}
}

// toAsk are the callers to ask keelie about. With refused, the ones refused now too.
func (s *standings) toAsk(now time.Time, refused bool) []caller {
	s.mu.Lock()
	defer s.mu.Unlock()
	var asks []caller
	for e := s.order.Front(); e != nil; e = e.Next() {
		k := e.Value.(*known)
		_, asked := s.asks[k.caller]
		if asked || (refused && now.Sub(k.calledAt) < forgetAfter && k.reason() != "") {
			asks = append(asks, k.caller)
		}
	}
	return asks
}

// standing is one caller of an answer. A member that is null, or not there, is nil.
type standing struct {
	ClientID       *string `json:"client_id"`
	ConsumerID     *string `json:"consumer_id"`
	SubscriptionID *string `json:"subscription_id"`
	CreditsLeft    *string `json:"credits_left"`
	LimitedBy      *string `json:"limited_by"`
}

// read takes in the standings of an answer. A caller of asked that is not in it
// is one keelie does not know: nothing stops it here. What is not a standing is
// left out.
func (s *standings) read(answer []byte, now time.Time, asked []caller) {
	var body struct {
		Standings []json.RawMessage `json:"standings"`
	}
	if json.Unmarshal(answer, &body) != nil || body.Standings == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	named := map[caller]struct{}{}
	for _, raw := range body.Standings {
		var item standing
		if json.Unmarshal(raw, &item) != nil || item.ClientID == nil {
			continue
		}
		c := caller{*item.ClientID, text(item.ConsumerID)}
		named[c] = struct{}{}
		if k := s.find(c); k != nil {
			s.take(k, item, now)
		}
	}
	for _, c := range asked {
		delete(s.asks, c)
		if _, ok := named[c]; ok {
			continue
		}
		if k := s.find(c); k != nil {
			k.readAt = now
			k.stopped = ""
			s.move(k, newAccount(""))
		}
	}
}

// take takes in one standing.
func (s *standings) take(k *known, item standing, now time.Time) {
	left, ok := credits(0), true
	if item.CreditsLeft != nil {
		left, ok = parseCredits(*item.CreditsLeft)
	}
	if !ok {
		return
	}
	k.readAt = now
	delete(s.asks, k.caller)
	switch reason := StopReason(text(item.LimitedBy)); reason {
	case StopSubscriptionInactive, StopCredentialRevoked:
		// The credits stay as they are: another credential of the subscription can still work.
		k.stopped = reason
		return
	}
	k.stopped = ""
	if id := text(item.SubscriptionID); id != "" && k.account.subscription != id {
		a := s.accounts[id]
		if a == nil {
			a = newAccount(id)
		}
		s.move(k, a)
		s.accounts[id] = a
	}
	a := k.account
	a.reason = StopCredits
	if text(item.LimitedBy) == string(StopSpendLimit) {
		a.reason = StopSpendLimit
	}
	a.limited = item.CreditsLeft != nil
	a.left = left
	for one := range a.callers {
		// keelie does not have these yet, so its number still holds them.
		a.left = a.left.plus(-one.unreported)
	}
}

func (s *standings) find(c caller) *known {
	if element, ok := s.callers[c]; ok {
		return element.Value.(*known)
	}
	return nil
}

func (s *standings) add(c caller, now time.Time) *known {
	for len(s.callers) >= s.max {
		gone := s.order.Remove(s.order.Front()).(*known)
		delete(s.callers, gone.caller)
		delete(s.asks, gone.caller)
		s.leave(gone)
	}
	k := &known{caller: c, account: newAccount(""), calledAt: now}
	k.account.callers[k] = struct{}{}
	s.callers[c] = s.order.PushBack(k)
	return k
}

func (s *standings) move(k *known, to *account) {
	s.leave(k)
	k.account = to
	to.callers[k] = struct{}{}
}

func (s *standings) leave(k *known) {
	delete(k.account.callers, k)
	if len(k.account.callers) == 0 && k.account.subscription != "" {
		delete(s.accounts, k.account.subscription)
	}
}

func newAccount(subscription string) *account {
	return &account{callers: map[*known]struct{}{}, reason: StopCredits, subscription: subscription}
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

var creditsForm = regexp.MustCompile(`^(-?)([0-9]+)(?:\.([0-9]+))?$`)

// parseCredits reads a plain decimal, and is false for any other text. A number
// past creditsLimit is that limit.
func parseCredits(value string) (credits, bool) {
	match := creditsForm.FindStringSubmatch(value)
	if match == nil {
		return 0, false
	}
	fraction := (match[3] + "000000")[:places]
	n, err := strconv.ParseInt(strings.TrimLeft(match[2], "0")+fraction, 10, 64)
	if err != nil {
		// Too many digits: the form is checked above.
		n = int64(creditsLimit)
	}
	c := min(credits(n), creditsLimit)
	if match[1] == "-" {
		c = -c
	}
	return c, true
}
