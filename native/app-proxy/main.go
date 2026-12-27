//go:build windows

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/engine"
	"sparklepro/app-proxy/internal/ipc"
)

func main() {
	var (
		configPath = flag.String("config", "", "Path to JSON EngineConfig file")
		dllPath    = flag.String("dll", "", "Path to WinDivert.dll (defaults to executable directory)")
		pipeName   = flag.String("pipe", "", "Windows Named Pipe path (e.g. \\\\.\\pipe\\sparklepro-app-proxy)")
		token      = flag.String("token", "", "Shared auth token for Named Pipe JSON-RPC")
		parentPID  = flag.Uint("parent-pid", 0, "Sparkle main process PID to watch")
		mihomoPID  = flag.Uint("mihomo-pid", 0, "Mihomo core PID to keep alive during autoLightweightMode: core")
		logFile    = flag.String("log-file", "", "Optional log output file path")
		statsEvery = flag.Int("stats-interval", 0, "Log summary stats every N seconds (0 disables)")
	)
	flag.Parse()

	if *logFile != "" {
		if f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			defer f.Close()
			log.SetOutput(f)
		}
	}

	resolvedDLL := *dllPath
	if resolvedDLL == "" {
		if exe, err := os.Executable(); err == nil {
			resolvedDLL = filepath.Join(filepath.Dir(exe), "WinDivert.dll")
		}
	}

	var cfg config.EngineConfig
	if *configPath != "" {
		raw, err := os.ReadFile(*configPath)
		if err != nil {
			log.Fatalf("read config %s: %v", *configPath, err)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			log.Fatalf("parse config %s: %v", *configPath, err)
		}
	} else {
		cfg = config.EngineConfig{
			Enabled:              false,
			DefaultProxy:         config.ProxyEndpoint{Address: "127.0.0.1:7897", SplitUDPByDestination: true},
			BypassPrivateNetwork: true,
			DNS:                  config.DNSConfig{Mode: config.DNSModeSmart},
		}
	}

	eng, err := engine.New(resolvedDLL, cfg)
	if err != nil {
		log.Fatalf("init engine: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := eng.Start(ctx); err != nil {
		log.Fatalf("start engine: %v", err)
	}
	defer eng.Stop()

	var watchedParent atomic.Uint32
	var watchedMihomo atomic.Uint32
	watchedParent.Store(uint32(*parentPID))
	watchedMihomo.Store(uint32(*mihomoPID))

	var srv *ipc.Server
	if *pipeName != "" {
		if *token == "" {
			log.Fatalf("--token is required when --pipe is specified")
		}
		srv = ipc.NewServer(
			*pipeName,
			*token,
			eng,
			func(pPID, mPID uint32) {
				watchedParent.Store(pPID)
				watchedMihomo.Store(mPID)
			},
			func() {
				cancel()
			},
		)
		if err := srv.Start(ctx); err != nil {
			log.Fatalf("start ipc server: %v", err)
		}
		defer srv.Close()
	}

	// Emit machine-readable READY line for managed spawn mode.
	readyJSON, _ := json.Marshal(map[string]any{
		"pid":         os.Getpid(),
		"pipe":        *pipeName,
		"dnscachePid": eng.Status().DnscachePID,
	})
	fmt.Printf("READY %s\n", readyJSON)

	// Watchdog: keep alive while either Sparkle UI (parentPID) or Mihomo core (mihomoPID) is alive.
	if *parentPID > 0 || *mihomoPID > 0 {
		go func() {
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					p := watchedParent.Load()
					m := watchedMihomo.Load()
					if p == 0 && m == 0 {
						continue
					}
					pAlive := p > 0 && isProcessAlive(p)
					mAlive := m > 0 && isProcessAlive(m)
					if !pAlive && !mAlive {
						log.Printf("[app-proxy] watched parent(%d) and mihomo(%d) both exited; shutting down", p, m)
						cancel()
						return
					}
				}
			}
		}()
	}

	if *statsEvery > 0 {
		go func() {
			ticker := time.NewTicker(time.Duration(*statsEvery) * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					eng.LogSummary()
				}
			}
		}()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sigCh:
		cancel()
	case <-ctx.Done():
	}
}

func isProcessAlive(pid uint32) bool {
	if pid == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	return code == stillActive
}
