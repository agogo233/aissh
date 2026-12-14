package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/agogo233/aissh/internal/gateway/admin"
	"github.com/agogo233/aissh/internal/gateway/api"
	"github.com/agogo233/aissh/internal/gateway/audit"
	"github.com/agogo233/aissh/internal/gateway/config"
	"github.com/agogo233/aissh/internal/gateway/configdb"
	"github.com/agogo233/aissh/internal/gateway/service"
	mcpconfig "github.com/agogo233/aissh/internal/mcp/config"
	mcpserver "github.com/agogo233/aissh/internal/mcp/server"
)

// aigate: single process with three listeners —
//   - data plane  :9090  /healthz /v1/hosts /v1/exec (principal tokens)
//   - admin plane :9091  /v1/admin/* + embedded UI (admin token, db store)
//   - MCP layer   :8080  SSE (MCP_TOKEN; off when the env var is empty)
//
// The MCP layer talks to the data plane over loopback with GATEWAY_TOKEN, so
// principal identity, policy and audit live in exactly one place.
func main() {
	configPath := flag.String("config", "config.yaml", "path to the gateway config file")
	flag.Parse()

	// Infrastructure settings (listen, audit store) always come from the
	// bootstrap YAML; policy may additionally live in the config database.
	infra, err := config.LoadInfra(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	var (
		snap *config.Config
		cdb  *configdb.DB
	)
	if infra.Store == "db" {
		dbPath := infra.ConfigDB
		if dbPath == "" {
			dbPath = config.DefaultConfigDB
		}
		cdb, err = configdb.Open(dbPath)
		if err != nil {
			log.Fatalf("configdb: %v", err)
		}
		if cdb.Empty() {
			if seed, seedErr := config.Load(*configPath); seedErr == nil {
				if err := cdb.Import(seed, "bootstrap"); err != nil {
					log.Printf("configdb: seed import failed: %v", err)
				}
			} else {
				log.Printf("configdb: cannot seed from %s: %v", *configPath, seedErr)
			}
		}
		snap, err = cdb.Load()
		if err != nil {
			if ysn, yerr := config.Load(*configPath); yerr == nil {
				log.Printf("configdb: load failed (%v); falling back to YAML policy", err)
				snap = ysn
			} else {
				log.Fatalf("configdb: load: %v (YAML fallback also invalid: %v)", err, yerr)
			}
		}
	} else {
		snap, err = config.Load(*configPath)
		if err != nil {
			log.Fatalf("config: %v", err)
		}
	}

	store, err := audit.Open(infra.Audit.DB, infra.Audit.StoreOutput, infra.Audit.RetentionDays)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}

	gw := service.New(snap, store)
	srv := &http.Server{
		Addr:              infra.Listen,
		Handler:           api.New(gw),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      330 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("aigate listening on %s (configStore=%s)", infra.Listen, storeKind(infra.Store))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	// The management plane is only available when policy is database-backed;
	// it listens on a separate address that should stay internal.
	var adminSrv *http.Server
	if infra.AdminListen != "" && cdb != nil {
		if infra.AdminToken == "" && infra.AdminTokenHash == "" {
			log.Fatalf("admin: set adminToken or adminTokenHash to enable the admin API")
		}
		ap := admin.New(cdb, store, gw, admin.NewAuth(infra.AdminToken, infra.AdminTokenHash))
		// A malformed adminTrustedProxies degrades to peer-IP rate limiting
		// (all operators share one bucket behind the proxy) rather than
		// crashing; log it loudly so the misconfiguration is not silent.
		if nets, perr := parseTrustedProxies(infra.AdminTrustedProxies); perr != nil {
			log.Printf("admin: ignoring adminTrustedProxies (%v); limiter keys on the socket peer", perr)
		} else {
			ap.SetTrustedProxies(nets)
		}
		adminSrv = &http.Server{
			Addr:              infra.AdminListen,
			Handler:           ap.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			WriteTimeout:      120 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			log.Printf("aigate admin listening on %s", infra.AdminListen)
			if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("admin listen: %v", err)
			}
		}()
	}

	// MCP layer: off unless MCP_TOKEN is set. When on, GATEWAY_URL defaults
	// to the in-process data listener so no cross-container URL is needed.
	var mcpSrv *http.Server
	mc := mcpconfig.Load()
	if mc.Enabled() {
		if mc.GatewayURL == "" {
			base, berr := mcpconfig.LoopbackBase(infra.Listen)
			if berr != nil {
				log.Fatalf("mcp: %v", berr)
			}
			mc.GatewayURL = base
		}
		if verr := mc.Validate(); verr != nil {
			log.Fatalf("mcp: %v", verr)
		}
		mcpSrv = mcpserver.New(mc)
		go func() {
			log.Printf("aigate mcp listening on %s (SSE)", mc.ListenAddr)
			if err := mcpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("mcp listen: %v", err)
			}
		}()
	} else {
		log.Printf("mcp: disabled (MCP_TOKEN not set)")
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	// Each listener gets its own shutdown budget: the data plane may hold
	// in-flight execs (330s write timeout) that would eat a shared context;
	// admin and MCP sessions are short-lived and can drain quickly.
	drain := func(s *http.Server, d time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		return s.Shutdown(ctx)
	}
	if err := drain(srv, 20*time.Second); err != nil {
		log.Printf("shutdown: %v", err)
	}
	if adminSrv != nil {
		_ = drain(adminSrv, 10*time.Second)
	}
	if mcpSrv != nil {
		_ = drain(mcpSrv, 10*time.Second)
	}
	if err := store.Close(); err != nil {
		log.Printf("close audit: %v", err)
	}
	if cdb != nil {
		_ = cdb.Close()
	}
}

func storeKind(k string) string {
	if k == "db" {
		return "db"
	}
	return "yaml"
}

// parseTrustedProxies accepts CIDRs ("10.0.0.0/8") or plain IPs (treated as
// /32, IPv6 as /128).
func parseTrustedProxies(entries []string) ([]net.IPNet, error) {
	var nets []net.IPNet
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			ones, bits := ip.DefaultMask().Size()
			nets = append(nets, net.IPNet{IP: ip, Mask: net.CIDRMask(ones, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(e)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR or IP %q", e)
		}
		nets = append(nets, *n)
	}
	return nets, nil
}
