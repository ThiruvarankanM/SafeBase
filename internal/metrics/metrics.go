package metrics

import (
	"fmt"
	"net/http"
	"sync/atomic"

	"go.uber.org/zap"
)

type Counters struct {
	QueriesTotal     atomic.Int64
	QueriesAllowed   atomic.Int64
	QueriesBlocked   atomic.Int64
	QueriesPending   atomic.Int64
	QueriesApproved  atomic.Int64
	QueriesCanceled  atomic.Int64
	QueriesTimeout   atomic.Int64
	ConnectionsTotal atomic.Int64
}

var Global = &Counters{}

func (c *Counters) IncAllowed()    { c.QueriesTotal.Add(1); c.QueriesAllowed.Add(1) }
func (c *Counters) IncBlocked()    { c.QueriesTotal.Add(1); c.QueriesBlocked.Add(1) }
func (c *Counters) IncPending()    { c.QueriesPending.Add(1) }
func (c *Counters) IncApproved()   { c.QueriesApproved.Add(1); c.QueriesPending.Add(-1) }
func (c *Counters) IncCanceled()   { c.QueriesCanceled.Add(1); c.QueriesPending.Add(-1) }
func (c *Counters) IncTimeout()    { c.QueriesTimeout.Add(1); c.QueriesPending.Add(-1) }
func (c *Counters) IncConnection() { c.ConnectionsTotal.Add(1) }

func (c *Counters) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# SafeBase Metrics\n")
	fmt.Fprintf(w, "safebase_queries_total %d\n", c.QueriesTotal.Load())
	fmt.Fprintf(w, "safebase_queries_allowed_total %d\n", c.QueriesAllowed.Load())
	fmt.Fprintf(w, "safebase_queries_blocked_total %d\n", c.QueriesBlocked.Load())
	fmt.Fprintf(w, "safebase_queries_pending %d\n", c.QueriesPending.Load())
	fmt.Fprintf(w, "safebase_queries_approved_total %d\n", c.QueriesApproved.Load())
	fmt.Fprintf(w, "safebase_queries_canceled_total %d\n", c.QueriesCanceled.Load())
	fmt.Fprintf(w, "safebase_queries_timeout_total %d\n", c.QueriesTimeout.Load())
	fmt.Fprintf(w, "safebase_connections_total %d\n", c.ConnectionsTotal.Load())
}

func StartServer(addr string, log *zap.Logger) {
	mux := http.NewServeMux()
	mux.Handle("/metrics", Global)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	})

	log.Info("metrics server listening", zap.String("addr", addr))
	go func() {
		if err := http.ListenAndServe(addr, mux); err != nil && err != http.ErrServerClosed {
			log.Error("metrics server error", zap.Error(err))
		}
	}()
}
