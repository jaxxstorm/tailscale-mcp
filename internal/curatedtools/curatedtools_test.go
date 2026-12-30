package curatedtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jaxxstorm/tailscale-mcp/internal/readapi"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func TestRegisterAllRegistersCuratedToolsWithoutLocalCLIByDefault(t *testing.T) {
	srv := server.NewMCPServer("test", "0.0.1")
	RegisterAll(srv, Options{Client: readapi.Client{Tailnet: "example.com"}, Check: allow})

	for _, name := range []string{"tailscale_status", "tailscale_get_acl", "tailscale_device_authorize", "tailscale_get_dns_configuration_curated"} {
		if srv.GetTool(name) == nil {
			t.Fatalf("expected tool %q to be registered", name)
		}
	}
	if srv.GetTool("tailscale_local_status") != nil {
		t.Fatal("local CLI tool registered without opt-in")
	}
}

func TestRegisterAllRegistersLocalCLIWhenEnabled(t *testing.T) {
	srv := server.NewMCPServer("test", "0.0.1")
	RegisterAll(srv, Options{Client: readapi.Client{Tailnet: "example.com"}, Check: allow, LocalCLI: true})
	for _, name := range []string{"tailscale_local_status", "tailscale_ping", "tailscale_netcheck", "tailscale_local_version"} {
		tool := srv.GetTool(name)
		if tool == nil {
			t.Fatalf("expected tool %q to be registered", name)
		}
		if tool.Tool.Annotations.ReadOnlyHint == nil || !*tool.Tool.Annotations.ReadOnlyHint {
			t.Fatalf("%s missing readOnlyHint", name)
		}
	}
}

func TestCuratedToolChecksGrantBeforeCallingAPI(t *testing.T) {
	called := false
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer backend.Close()

	srv := server.NewMCPServer("test", "0.0.1")
	RegisterAll(srv, Options{Client: readapi.Client{Tailnet: "example.com", BaseURL: backend.URL}, Check: func(context.Context, string) error { return errors.New("denied") }})
	tool := srv.GetTool("tailscale_status")
	if tool == nil {
		t.Fatal("tailscale_status not registered")
	}
	result, err := tool.Handler(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{Arguments: map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("expected tool error result, got %#v", result)
	}
	if called {
		t.Fatal("API called after grant denial")
	}
}

func TestACLGetReturnsPolicyAndETag(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tailnet/example.com/acl" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("ETag", `"abc"`)
		_, _ = w.Write([]byte("// policy\n{}"))
	}))
	defer backend.Close()

	srv := server.NewMCPServer("test", "0.0.1")
	RegisterAll(srv, Options{Client: readapi.Client{Tailnet: "example.com", BaseURL: backend.URL}, Check: allow})
	tool := srv.GetTool("tailscale_get_acl")
	result, err := tool.Handler(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{Arguments: map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	text := result.Content[0].(mcp.TextContent).Text
	if !strings.Contains(text, "// policy") || !strings.Contains(text, `abc`) {
		t.Fatalf("unexpected ACL response %s", text)
	}
}

func TestValidateConfirm(t *testing.T) {
	if err := validateConfirm("deleteDevice", map[string]any{"confirm": "deleteDevice"}); err != nil {
		t.Fatal(err)
	}
	if err := validateConfirm("deleteDevice", map[string]any{"confirm": "wrong"}); err == nil {
		t.Fatal("expected confirmation error")
	}
}

func TestInputValidationHelpers(t *testing.T) {
	if !validPingTarget("host-1.example") || validPingTarget("-bad") || validPingTarget("bad..host") {
		t.Fatal("unexpected ping target validation result")
	}
	if !isCIDR("10.0.0.0/24") || isCIDR("10.0.0.0") {
		t.Fatal("unexpected CIDR validation result")
	}
}

func TestRunTailscaleCLIJSONWithStderrWarning(t *testing.T) {
	for _, tt := range []struct {
		name   string
		args   []string
		script string
		want   any
	}{
		{
			name: "netcheck",
			args: []string{"netcheck", "--format=json"},
			script: `[ "$*" = "netcheck --format=json" ] || exit 2
printf '%s\n' '# Warning: this JSON format is not yet considered a stable interface' >&2
printf '%s\n' '{"UDP":true}'
`,
			want: map[string]any{"UDP": true},
		},
		{
			name: "status",
			args: []string{"status", "--json"},
			script: `[ "$*" = "status --json" ] || exit 2
printf '%s\n' 'Warning: client version "1.104.0-t123" != tailscaled server version "1.104.0"' >&2
printf '%s\n' '{"BackendState":"Running"}'
`,
			want: map[string]any{"BackendState": "Running"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTailscaleCLI(t, tt.script)
			got, err := runTailscaleCLI(context.Background(), tt.args, true)
			if err != nil {
				t.Fatalf("valid JSON stdout with a stderr warning: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestRunTailscaleCLIFailure(t *testing.T) {
	fakeTailscaleCLI(t, "printf 'partial output\\n'; printf 'daemon unavailable\\n' >&2; exit 7\n")
	for _, parseJSON := range []bool{false, true} {
		t.Run(fmt.Sprint(parseJSON), func(t *testing.T) {
			got, err := runTailscaleCLI(context.Background(), []string{"status", "--json"}, parseJSON)
			var exitErr *exec.ExitError
			if got != nil || !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
				t.Fatalf("got %#v, %v; want wrapped exit status 7", got, err)
			}
			for _, text := range []string{"tailscale status --json failed", "partial output", "daemon unavailable"} {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("error %q missing %q", err, text)
				}
			}
			if parseJSON && !strings.HasSuffix(err.Error(), "daemon unavailable\npartial output") {
				t.Errorf("error %q should show stderr first without an extra newline", err)
			}
		})
	}
}

func TestRunTailscaleCLIJSONFailureKeepsStderrAtOutputLimit(t *testing.T) {
	fakeTailscaleCLI(t, "printf 'daemon unavailable' >&2; printf '%01048576d' 0; exit 7\n")
	got, err := runTailscaleCLI(context.Background(), []string{"status", "--json"}, true)
	var exitErr *exec.ExitError
	if got != nil || !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
		t.Fatalf("got %#v, %v; want wrapped exit status 7", got, err)
	}
	output, _ := strings.CutPrefix(err.Error(), "tailscale status --json failed: "+exitErr.Error()+": ")
	if !strings.HasPrefix(output, "daemon unavailable\n0") {
		t.Errorf("output starts with %.24q; want stderr diagnostic separated from stdout", output)
	}
	if len(output) != 1<<20 {
		t.Errorf("output size = %d; want 1 MiB", len(output))
	}
}

func TestRunTailscaleCLIInvalidJSON(t *testing.T) {
	for _, tt := range []struct {
		name   string
		script string
	}{
		{"invalid_stdout", "printf 'not JSON'; printf '{}' >&2\n"},
		{"output_limit", "printf '\"%01048576d\"' 0\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTailscaleCLI(t, tt.script)
			got, err := runTailscaleCLI(context.Background(), []string{"status", "--json"}, true)
			var syntaxErr *json.SyntaxError
			if got != nil || !errors.As(err, &syntaxErr) {
				t.Fatalf("got %#v, %v; want JSON syntax error", got, err)
			}
		})
	}
}

func TestRunTailscaleCLIText(t *testing.T) {
	for _, tt := range []struct {
		name   string
		script string
		want   string
	}{
		{"combined_output", "printf ' warning\\n' >&2; printf 'version \\n'\n", "warning\nversion"},
		{"output_limit", "printf '%01048577d' 0\n", strings.Repeat("0", 1<<20)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTailscaleCLI(t, tt.script)
			got, err := runTailscaleCLI(context.Background(), []string{"version"}, false)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("output differs from expected %d-byte text", len(tt.want))
			}
		})
	}
}

func TestRunTailscaleCLIContext(t *testing.T) {
	fakeTailscaleCLI(t, "exec /bin/sleep 5\n")
	for _, parseJSON := range []bool{false, true} {
		for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
			t.Run(fmt.Sprintf("json=%t/%v", parseJSON, want), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
				defer cancel()
				if want == context.Canceled {
					cancel()
				}
				got, err := runTailscaleCLI(ctx, []string{"status", "--json"}, parseJSON)
				if got != nil || !errors.Is(err, want) {
					t.Fatalf("got %#v, %v; want %v", got, err, want)
				}
			})
		}
	}
}

func TestRunTailscaleCLIMissingExecutable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, parseJSON := range []bool{false, true} {
		t.Run(fmt.Sprint(parseJSON), func(t *testing.T) {
			got, err := runTailscaleCLI(context.Background(), []string{"version"}, parseJSON)
			if got != nil || !errors.Is(err, exec.ErrNotFound) {
				t.Fatalf("got %#v, %v; want executable not found", got, err)
			}
		})
	}
}

func fakeTailscaleCLI(t *testing.T, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fixture requires /bin/sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tailscale"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

func allow(context.Context, string) error { return nil }
