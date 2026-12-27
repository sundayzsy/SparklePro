//go:build windows

package ipc

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"sync"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/engine"
	"sparklepro/app-proxy/internal/proc"
)

// Request is a single line-delimited JSON-RPC command over the Named Pipe.
type Request struct {
	ID     string          `json:"id,omitempty"`
	Token  string          `json:"token"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is a single line-delimited JSON-RPC reply.
type Response struct {
	ID    string `json:"id,omitempty"`
	OK    bool   `json:"ok"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

// WatchPidsParams updates parent/mihomo PIDs monitored for lifecycle cleanup (e.g. autoLightweightMode: core).
type WatchPidsParams struct {
	ParentPID uint32 `json:"parentPid,omitempty"`
	MihomoPID uint32 `json:"mihomoPid,omitempty"`
}

// Server exposes authenticated JSON-RPC controls over a Windows Named Pipe.
type Server struct {
	pipeName   string
	token      string
	eng        *engine.Engine
	onWatchPid func(parentPID, mihomoPID uint32)
	onShutdown func()
	ln         net.Listener
	wg         sync.WaitGroup
}

// NewServer creates a Named Pipe server secured for the current user (including Medium-IL clients talking to High-IL helper).
func NewServer(
	pipeName, token string,
	eng *engine.Engine,
	onWatchPid func(parentPID, mihomoPID uint32),
	onShutdown func(),
) *Server {
	return &Server{
		pipeName:   pipeName,
		token:      token,
		eng:        eng,
		onWatchPid: onWatchPid,
		onShutdown: onShutdown,
	}
}

// Start opens the Named Pipe and begins serving JSON-RPC clients until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	sddl := buildPipeSDDL()
	ln, err := winio.ListenPipe(s.pipeName, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
		InputBufferSize:    128 * 1024,
		OutputBufferSize:   128 * 1024,
	})
	if err != nil {
		return fmt.Errorf("listen named pipe %s: %w", s.pipeName, err)
	}
	s.ln = ln

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-ctx.Done():
					return
				default:
					return
				}
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.handleConn(c)
			}(conn)
		}
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	return nil
}

// Close closes the Named Pipe listener and waits for active handlers.
func (s *Server) Close() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.wg.Wait()
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(conn)

	for scanner.Scan() {
		var req Request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			_ = enc.Encode(Response{OK: false, Error: "invalid json request"})
			continue
		}
		if subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.token)) != 1 {
			_ = enc.Encode(Response{ID: req.ID, OK: false, Error: "unauthorized"})
			return
		}
		resp := s.dispatch(req)
		resp.ID = req.ID
		if err := enc.Encode(resp); err != nil {
			return
		}
		if req.Method == "shutdown" {
			return
		}
	}
}

func (s *Server) dispatch(req Request) Response {
	switch req.Method {
	case "ping":
		return Response{OK: true, Data: map[string]any{"pong": true}}
	case "status":
		return Response{OK: true, Data: s.eng.Status()}
	case "update_config":
		var cfg config.EngineConfig
		if err := json.Unmarshal(req.Params, &cfg); err != nil {
			return Response{OK: false, Error: fmt.Sprintf("decode config: %v", err)}
		}
		if err := s.eng.UpdateConfig(cfg); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		return Response{OK: true, Data: s.eng.Status()}
	case "list_processes":
		return Response{OK: true, Data: proc.ListRunningProcesses()}
	case "flow_owners":
		return Response{OK: true, Data: s.eng.FlowOwners()}
	case "update_watch_pids":
		var p WatchPidsParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return Response{OK: false, Error: fmt.Sprintf("decode watch pids: %v", err)}
		}
		if s.onWatchPid != nil {
			s.onWatchPid(p.ParentPID, p.MihomoPID)
		}
		return Response{OK: true}
	case "shutdown":
		if s.onShutdown != nil {
			go s.onShutdown()
		}
		return Response{OK: true}
	default:
		return Response{OK: false, Error: fmt.Sprintf("unknown method %q", req.Method)}
	}
}

// buildPipeSDDL allows SYSTEM, Builtin Administrators, and the current user SID at Medium integrity
// so a standard-privilege Electron UI can connect to an elevated helper under the same user account.
func buildPipeSDDL() string {
	userSID := ""
	if tok := windows.GetCurrentProcessToken(); tok != 0 {
		if tu, err := tok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
			userSID = tu.User.Sid.String()
		}
	}
	if userSID != "" {
		return fmt.Sprintf("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)S:(ML;;NW;;;ME)", userSID)
	}
	return "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)S:(ML;;NW;;;ME)"
}
