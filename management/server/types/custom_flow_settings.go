package types

// [custom] flow logging: account settings for network traffic events that upstream
// does not persist on self-hosted management. They travel inside ExtraSettings
// (field FlowLog, not stored with the account) and are persisted by
// management/internals/custom/flowlog in a table of its own.
//
// In a request (PUT /api/accounts/{id}) a nil field means "keep the current value";
// in settings read from the server every field is set.
type FlowLogSettings struct {
	// IntervalSeconds is the clients' reporting/aggregation window.
	IntervalSeconds *int
	// ICMPUntil stores ICMP flows until this RFC 3339 time, "forever", or "" (off).
	ICMPUntil *string
	// DNSEnabled collects DNS flows (UDP 53 and the DNS forwarder).
	DNSEnabled *bool
	// ExitNodeEnabled collects flows through exit nodes.
	ExitNodeEnabled *bool
	// RetentionDays keeps per-window flow rows this long.
	RetentionDays *int
	// RollupDays keeps the hourly summaries this long.
	RollupDays *int
}

// Copy returns a deep copy.
func (f FlowLogSettings) Copy() FlowLogSettings {
	return FlowLogSettings{
		IntervalSeconds: copyPtr(f.IntervalSeconds),
		ICMPUntil:       copyPtr(f.ICMPUntil),
		DNSEnabled:      copyPtr(f.DNSEnabled),
		ExitNodeEnabled: copyPtr(f.ExitNodeEnabled),
		RetentionDays:   copyPtr(f.RetentionDays),
		RollupDays:      copyPtr(f.RollupDays),
	}
}

func copyPtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
