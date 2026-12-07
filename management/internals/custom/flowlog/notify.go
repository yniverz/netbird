package flowlog

import "sync"

// Network map updates carry no NetbirdConfig, so a FlowConfig change would only reach clients
// at their next credentials refresh (relay credentials TTL × 3/4, often hours) or reconnect.
// The credentials refresh loop of every peer (token_mgr.go) also waits on ConfigChanged and
// then pushes its usual refresh, which carries the new FlowConfig.

var (
	notifyMu sync.Mutex
	notify   = map[string]chan struct{}{}
)

// ConfigChanged returns a channel that is closed at the account's next FlowConfig change.
func ConfigChanged(accountID string) <-chan struct{} {
	notifyMu.Lock()
	defer notifyMu.Unlock()
	ch, ok := notify[accountID]
	if !ok {
		ch = make(chan struct{})
		notify[accountID] = ch
	}
	return ch
}

// signalConfigChanged wakes every waiter of the account.
func signalConfigChanged(accountID string) {
	notifyMu.Lock()
	defer notifyMu.Unlock()
	if ch, ok := notify[accountID]; ok {
		close(ch)
		delete(notify, accountID)
	}
}
