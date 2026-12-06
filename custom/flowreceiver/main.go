// Command flowrx is a flow receiver for NetBird clients: it accepts the
// "network traffic events" that clients send when management gives them a
// FlowConfig (see management/internals/shared/grpc/custom_flow.go), stores them
// in SQLite and serves them read-only over HTTP for other tools.
//
//	flowrx serve                      run the receiver (configured by FLOWRX_* env)
//	flowrx icmp on [duration] | off | status
//	                                  store ICMP flows (default: dropped); "on" without a
//	                                  duration lasts 1h, "on forever" until "off"
//	flowrx top [-since 1h] [-names names.json] [-n 25]
//	                                  print the busiest flows from the database
//
// Environment:
//
//	FLOWRX_LISTEN      gRPC address for clients (default 127.0.0.1:7090); Linux binds with
//	                   IP_FREEBIND, so a mesh address works before the interface is up
//	FLOWRX_HTTP        read-only HTTP API address (default 127.0.0.1:7091, empty = off)
//	FLOWRX_API_TOKEN   bearer token required by the HTTP API (optional, file: FLOWRX_API_TOKEN_FILE)
//	FLOWRX_SECRET      shared secret = management's NB_FLOW_SECRET (or FLOWRX_SECRET_FILE)
//	FLOWRX_DATA        data directory (default /var/lib/flowrx)
//	FLOWRX_RETENTION   keep rows this long (default 168h)
package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(loadConfig())
	case "icmp":
		err = icmpCommand(loadConfig().dataDir, os.Args[2:])
	case "top":
		err = topCommand(loadConfig().dataDir, os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "flowrx:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: flowrx serve | icmp on [duration|forever] | icmp off | icmp status | top [-since 1h] [-names file] [-n 25]")
	os.Exit(2)
}

type config struct {
	listen    string
	httpAddr  string
	apiToken  string
	secret    []byte
	dataDir   string
	retention time.Duration
}

func loadConfig() config {
	c := config{
		listen:    envOr("FLOWRX_LISTEN", "127.0.0.1:7090"),
		httpAddr:  envOr("FLOWRX_HTTP", "127.0.0.1:7091"),
		apiToken:  secretValue("FLOWRX_API_TOKEN"),
		secret:    []byte(secretValue("FLOWRX_SECRET")),
		dataDir:   envOr("FLOWRX_DATA", "/var/lib/flowrx"),
		retention: 7 * 24 * time.Hour,
	}
	if v := os.Getenv("FLOWRX_RETENTION"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			c.retention = d
		}
	}
	if _, ok := os.LookupEnv("FLOWRX_HTTP"); ok && os.Getenv("FLOWRX_HTTP") == "" {
		c.httpAddr = ""
	}
	return c
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// secretValue reads NAME, or the file named by NAME_FILE.
func secretValue(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	if f := os.Getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flowrx: reading %s: %v\n", f, err)
			os.Exit(1)
		}
		return strings.TrimSpace(string(b))
	}
	return ""
}
