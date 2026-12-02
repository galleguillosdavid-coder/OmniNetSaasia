package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// StartHTTPServer binds and serves the local NetPulse dashboard, PAC, and API routes.
func StartHTTPServer(rt *Runtime) (*http.Server, net.Listener, error) {
	addr := fmt.Sprintf("%s:%d", rt.Config.APIHost, rt.Config.APIPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		rt.Config.APIPort = tcpAddr.Port
	}
	srv := &http.Server{
		Handler:           rt.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln, nil
}

// ShutdownHTTPServer gracefully stops HTTP serving and background NetPulse services.
func ShutdownHTTPServer(srv *http.Server, rt *Runtime) {
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if rt != nil {
		rt.StopServices()
	}
}
