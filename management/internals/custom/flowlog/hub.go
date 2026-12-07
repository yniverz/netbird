package flowlog

import "sync"

// hub fans stored batches out to live subscribers (the SSE stream), per account.
type hub struct {
	mu   sync.Mutex
	subs map[chan []Row]string // channel -> account ID
}

func newHub() *hub { return &hub{subs: map[chan []Row]string{}} }

func (h *hub) subscribe(accountID string) chan []Row {
	ch := make(chan []Row, 64)
	h.mu.Lock()
	h.subs[ch] = accountID
	h.mu.Unlock()
	return ch
}

func (h *hub) unsubscribe(ch chan []Row) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

// publish sends each subscriber the rows of its account. A slow subscriber misses batches
// instead of blocking the writer.
func (h *hub) publish(rows []Row) {
	if len(rows) == 0 {
		return
	}
	byAccount := map[string][]Row{}
	for _, r := range rows {
		byAccount[r.AccountID] = append(byAccount[r.AccountID], r)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch, acc := range h.subs {
		if rs := byAccount[acc]; len(rs) > 0 {
			select {
			case ch <- rs:
			default:
			}
		}
	}
}
