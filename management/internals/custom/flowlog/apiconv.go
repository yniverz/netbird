package flowlog

import (
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// ExtraFromAPI is the hook in the accounts handler's request conversion: it copies the
// fork's settings fields from the API request into ext.FlowLog (nil = keep current value)
// and validates the values that are set, before anything is saved.
func ExtraFromAPI(req *api.AccountExtraSettings, ext *types.ExtraSettings) error {
	if req == nil || ext == nil {
		return nil
	}
	ext.FlowLog = types.FlowLogSettings{
		IntervalSeconds: req.NetworkTrafficIntervalSeconds,
		ICMPUntil:       req.NetworkTrafficIcmpUntil,
		DNSEnabled:      req.NetworkTrafficDnsEnabled,
		ExitNodeEnabled: req.NetworkTrafficExitNodeEnabled,
		RetentionDays:   req.NetworkTrafficRetentionDays,
		RollupDays:      req.NetworkTrafficRollupDays,
	}.Copy()
	if ext.FlowLog.DNSEnabled != nil {
		ext.FlowDnsCollectionEnabled = *ext.FlowLog.DNSEnabled
	}
	if ext.FlowLog.ExitNodeEnabled != nil {
		ext.FlowENCollectionEnabled = *ext.FlowLog.ExitNodeEnabled
	}
	// Validate the set fields against the limits; unset ones get a valid placeholder.
	probe := Settings{IntervalSeconds: 60, RetentionDays: 7, RollupDays: 365}.merged(ext)
	return probe.Validate()
}

// ExtraToAPI is the hook in the accounts handler's response conversion.
func ExtraToAPI(ext *types.ExtraSettings, resp *api.AccountExtraSettings) {
	if ext == nil || resp == nil {
		return
	}
	f := ext.FlowLog.Copy()
	resp.NetworkTrafficIntervalSeconds = f.IntervalSeconds
	resp.NetworkTrafficIcmpUntil = f.ICMPUntil
	resp.NetworkTrafficDnsEnabled = f.DNSEnabled
	resp.NetworkTrafficExitNodeEnabled = f.ExitNodeEnabled
	resp.NetworkTrafficRetentionDays = f.RetentionDays
	resp.NetworkTrafficRollupDays = f.RollupDays
	if resp.NetworkTrafficLogsGroups == nil {
		resp.NetworkTrafficLogsGroups = []string{}
	}
}
