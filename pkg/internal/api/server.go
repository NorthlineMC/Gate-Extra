package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"github.com/go-logr/logr"
	"golang.org/x/sync/errgroup"

	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/internal/api/gen/minekube/gate/v1/gatev1connect"
)

func NewServer(cfg Config, h gatev1connect.GateServiceHandler) *Server {
	return &Server{
		cfg: cfg,
		h:   h,
	}
}

type Server struct {
	cfg Config
	h   gatev1connect.GateServiceHandler
}

func (s *Server) Start(ctx context.Context) error {
	log := logr.FromContextOrDiscard(ctx)
	log.Info("starting api service", "bind", s.cfg.Bind)

	otelInterceptor, err := otelconnect.NewInterceptor()
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle(gatev1connect.NewGateServiceHandler(s.h, connect.WithInterceptors(otelInterceptor)))
	registerExtraHTTPHandlers(mux, s.h)

	hs := newHTTPServer(s.cfg.Bind, mux, ctx)

	eg, ctx := errgroup.WithContext(ctx)

	eg.Go(func() error {
		<-ctx.Done()
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Second*5)
		defer cancel()
		return hs.Shutdown(stopCtx)
	})
	eg.Go(func() error { return ignoreClosed(hs.ListenAndServe()) })

	return eg.Wait()
}

// newHTTPServer builds the API server: HTTP/1.1 plus cleartext HTTP/2 (h2c,
// prior knowledge), which is what gRPC/Connect clients expect from a
// non-TLS endpoint. The x/net/http2/h2c wrapper used to provide this; it is
// deprecated in favour of http.Server.Protocols.
func newHTTPServer(bind string, handler http.Handler, baseCtx context.Context) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	return &http.Server{
		Addr:              bind,
		Handler:           handler,
		Protocols:         protocols,
		ReadTimeout:       time.Second * 5,
		ReadHeaderTimeout: time.Second * 5,
		WriteTimeout:      time.Second * 30,
		IdleTimeout:       time.Second * 30,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
}

func ignoreClosed(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func registerExtraHTTPHandlers(mux *http.ServeMux, h gatev1connect.GateServiceHandler) {
	var authProvider ExtraAuthConfigProvider
	if ap, ok := h.(interface {
		ExtraAuthConfig() config.APIAuthConfig
	}); ok {
		authProvider = ap.ExtraAuthConfig
	}
	var failureRecorder ExtraAuthFailureRecorder
	if fr, ok := h.(interface {
		RecordExtraAuthFailure(remoteAddr, detail string)
	}); ok {
		failureRecorder = fr.RecordExtraAuthFailure
	}
	wrap := func(fn http.HandlerFunc) http.HandlerFunc {
		return WrapExtraAuth(authProvider, failureRecorder, fn)
	}

	if extraHTTP, ok := h.(interface {
		ServeExtraListenersHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/listeners", wrap(extraHTTP.ServeExtraListenersHTTP))
	}
	if diagHTTP, ok := h.(interface {
		ServeExtraDiagnosticsHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/diagnostics", wrap(diagHTTP.ServeExtraDiagnosticsHTTP))
	}
	if overviewHTTP, ok := h.(interface {
		ServeExtraInsightsOverviewHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/insights/overview", wrap(overviewHTTP.ServeExtraInsightsOverviewHTTP))
	}
	if connsHTTP, ok := h.(interface {
		ServeExtraInsightsConnectionsHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/insights/connections", wrap(connsHTTP.ServeExtraInsightsConnectionsHTTP))
	}
	if histHTTP, ok := h.(interface {
		ServeExtraInsightsHistoryHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/insights/history", wrap(histHTTP.ServeExtraInsightsHistoryHTTP))
	}
	if benchHTTP, ok := h.(interface {
		ServeExtraRoutingBenchmarkHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/routing/benchmark", wrap(benchHTTP.ServeExtraRoutingBenchmarkHTTP))
	}
	if healthHTTP, ok := h.(interface {
		ServeExtraHealthBackendsHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/health/backends", wrap(healthHTTP.ServeExtraHealthBackendsHTTP))
	}
	if drainHTTP, ok := h.(interface {
		ServeExtraDrainingHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/draining", wrap(drainHTTP.ServeExtraDrainingHTTP))
	}
	if secHTTP, ok := h.(interface {
		ServeExtraSecurityEventsHTTP(http.ResponseWriter, *http.Request)
	}); ok {
		mux.HandleFunc("/extra/v1/security/events", wrap(secHTTP.ServeExtraSecurityEventsHTTP))
	}
}
