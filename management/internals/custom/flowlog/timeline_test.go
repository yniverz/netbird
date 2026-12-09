package flowlog

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testService: a store with rows, the test snapshot cached for account "acc".
func testService(t *testing.T, rows []Row) *Service {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	_, err = st.InsertBatch(context.Background(), rows)
	require.NoError(t, err)
	e := newEnricher(nil, nil, nil, "")
	s := testSnapshot()
	s.at = time.Now().Add(time.Hour) // never stale in the test
	e.cache["acc"] = s
	return &Service{flows: st, enricher: e}
}

func at(r Row, ts int64) Row {
	r.TS, r.WindowStart, r.WindowEnd = ts, ts-60000, ts
	return r
}

func TestTimeline(t *testing.T) {
	ctx := context.Background()
	base := time.Now().Truncate(time.Hour).Add(-2 * time.Hour).UnixMilli()
	// the same connection reported by both ends (the larger report counts), in minute 0
	a := at(row(1, "laptop", "100.64.0.10", "192.168.1.5", 445, 6), base+1000)
	a.DstResource = "pub-host"
	a.RxBytes, a.TxBytes = 1000, 0
	b := at(row(2, "router", "100.64.0.10", "192.168.1.5", 445, 6), base+2000)
	b.RxBytes, b.TxBytes = 400, 0
	// another destination in minute 1, one in minute 3
	c := at(row(3, "laptop", "100.64.0.10", "100.64.0.20", 22, 6), base+61000)
	d := at(row(4, "laptop", "100.64.0.10", "100.64.0.20", 22, 6), base+3*60000+5)
	other := at(row(5, "x", "1.1.1.1", "2.2.2.2", 1, 6), base+1000)
	other.AccountID = "other"
	svc := testService(t, []Row{a, b, c, d, other})

	resp, err := svc.Timeline(ctx, "acc", "u", time.UnixMilli(base), time.UnixMilli(base+5*60000), time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(60), resp.Step)
	assert.Equal(t, base+1000, resp.Oldest)
	require.Len(t, resp.Data, 3)
	assert.Equal(t, TimelineRow{T: base, DstIP: "192.168.1.5", DstID: "res-host", DstType: TypeHostResource, Bytes: 1000, Conns: 1}, resp.Data[0])
	assert.Equal(t, base+60000, resp.Data[1].T)
	assert.Equal(t, "router", resp.Data[1].DstID)
	assert.Equal(t, int64(150), resp.Data[1].Bytes)
	assert.Equal(t, base+3*60000, resp.Data[2].T)

	// 5-minute buckets: minute 1 and 3 fall together
	resp, err = svc.Timeline(ctx, "acc", "u", time.UnixMilli(base), time.UnixMilli(base+5*60000), 5*time.Minute)
	require.NoError(t, err)
	require.Len(t, resp.Data, 2)
	for _, r := range resp.Data {
		assert.Equal(t, base, r.T)
		if r.DstID == "router" {
			assert.Equal(t, int64(300), r.Bytes)
		}
	}

	// hourly steps read the rollup where it is done, raw rows after
	_, err = svc.flows.Rollup(ctx, time.UnixMilli(base+hourMs+10), 0)
	require.NoError(t, err)
	resp, err = svc.Timeline(ctx, "acc", "u", time.UnixMilli(base), time.UnixMilli(base+2*hourMs), time.Hour)
	require.NoError(t, err)
	var total int64
	for _, r := range resp.Data {
		assert.Equal(t, base, r.T)
		total += r.Bytes
	}
	assert.Equal(t, int64(1000+150+150), total)
}

func TestAggregate(t *testing.T) {
	ctx := context.Background()
	base := time.Now().Truncate(time.Hour).Add(-3 * time.Hour).UnixMilli()
	a := at(row(1, "laptop", "100.64.0.10", "192.168.1.5", 445, 6), base+1000)
	a.RuleID = "pol1"
	a2 := at(row(2, "laptop", "100.64.0.10", "192.168.1.5", 445, 6), base+2*60000)
	a2.RuleID = "pol1"
	a2.Ends = 1
	c := at(row(3, "laptop", "100.64.0.10", "100.64.0.20", 0, 1), base+hourMs+5)
	svc := testService(t, []Row{a, a2, c})

	resp, err := svc.Aggregate(ctx, "acc", "u", time.UnixMilli(base), time.UnixMilli(base+2*hourMs))
	require.NoError(t, err)
	require.Len(t, resp.Data, 2)
	byDst := map[string]int{}
	for i, e := range resp.Data {
		byDst[e.Destination.Address] = i
		assert.Equal(t, time.UnixMilli(base).UTC(), e.WindowStart)
	}
	smb := resp.Data[byDst["192.168.1.5:445"]]
	assert.Equal(t, 200, smb.RxBytes)
	assert.Equal(t, 2, smb.NumOfStarts)
	assert.Equal(t, 1, smb.NumOfEnds)
	assert.Equal(t, "pol1", smb.Policy.Id)
	assert.NotEqual(t, resp.Data[0].FlowId, resp.Data[1].FlowId)

	// rows older than the raw retention come from the hourly rollup
	_, err = svc.flows.Rollup(ctx, time.UnixMilli(base+3*hourMs), 0)
	require.NoError(t, err)
	_, err = svc.flows.DeleteOlderThan(ctx, "acc", time.UnixMilli(base+hourMs))
	require.NoError(t, err)
	resp, err = svc.Aggregate(ctx, "acc", "u", time.UnixMilli(base), time.UnixMilli(base+2*hourMs))
	require.NoError(t, err)
	require.Len(t, resp.Data, 2, "hourly rows for the deleted hour + the raw row")
}

func TestTimelineHTTPValidation(t *testing.T) {
	for _, u := range []string{
		"/x?start_date=2026-12-01T00:00:00Z&end_date=2026-11-01T00:00:00Z",
		"/x?start_date=bad&end_date=2026-11-01T00:00:00Z",
		"/x?start_date=2020-01-01T00:00:00Z&end_date=2026-11-01T00:00:00Z",
	} {
		_, _, err := parseRange(httptest.NewRequest("GET", u, nil))
		assert.Error(t, err, u)
	}
	f, to, err := parseRange(httptest.NewRequest("GET", "/x?start_date=2026-12-01T00:00:00Z&end_date=2026-12-02T00:00:00Z", nil))
	require.NoError(t, err)
	assert.Equal(t, 24*time.Hour, to.Sub(f))
}
