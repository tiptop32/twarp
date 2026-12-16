package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tiptop32/twarp/internal/sysexec"
)

func TestRunMCPRejectsRoot(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"mcp"}, &stdout, &stderr, cliDeps{Sys: cliTestSys{euid: 0}})
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "do not run mcp with sudo") {
		t.Fatalf("root mcp = (%d, %q, %q), want refusal", code, stdout.String(), stderr.String())
	}
}

func TestRunMCPServesToolsOverPipesUntilEOF(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	configText := "gateway:\n  socks: 192.0.2.10:1080\n  domains: [intra.example]\n  dns: 100.64.0.53\n  allowed_ranges: [100.64.0.0/10]\n"
	if err := os.WriteFile(filepath.Join(home, "twarp.yaml"), []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &sysexec.Fake{}
	for _, extra := range []string{"100.65.1.2 link#4 UH utun4\n", ""} {
		runner.Expect = append(runner.Expect,
			sysexec.ExpectedCall{Call: sysexec.Call{Name: "netstat", Args: []string{"-rn"}}, Response: sysexec.Response{Output: []byte("Internet:\ndefault link#4 UGSc utun4\n" + extra + "Internet6:\ndefault link#4 UGSc utun4\n")}},
			sysexec.ExpectedCall{Call: sysexec.Call{Name: "ifconfig", Args: []string{"-a"}}, Response: sysexec.Response{Output: []byte("utun4: flags=8051\n inet 192.0.2.2\n")}})
	}
	serverReader, clientWriter := io.Pipe()
	clientReader, serverWriter := io.Pipe()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runWithDeps([]string{"mcp"}, serverWriter, &stderr, cliDeps{
			Sys:    cliTestSys{euid: 501, env: map[string]string{"TWARP_HOME": home, "TWARP_OUT": filepath.Join(base, "out")}},
			Stdin:  serverReader,
			Runner: runner,
			MCPTransport: func(stdin io.Reader, stdout io.Writer) sdk.Transport {
				return &sdk.IOTransport{Reader: stdin.(io.ReadCloser), Writer: stdout.(io.WriteCloser)}
			},
		})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := sdk.NewClient(&sdk.Implementation{Name: "twarp-cli-test", Version: "test"}, nil)
	session, err := client.Connect(ctx, &sdk.IOTransport{Reader: clientReader, Writer: clientWriter}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 3 {
		t.Errorf("tools/list returned %d tools, want 3", len(tools.Tools))
	}
	updated := strings.NewReplacer("100.64.0.0/10", "100.65.0.0/16", "192.0.2.10", "100.65.1.1").Replace(configText) + "gateway_only: true\nvpn:\n  enabled: false\n"
	if err := os.WriteFile(filepath.Join(home, "twarp.yaml"), []byte(updated), 0600); err != nil {
		t.Fatal(err)
	}
	list, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "gateway_ip_list", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(list.StructuredContent)
	if err != nil || !strings.Contains(string(data), "100.65.0.0/16") {
		t.Fatalf("stale list %s %v", data, err)
	}
	for _, ip := range []string{"100.64.1.1", "100.65.1.1", "100.65.1.2", "100.65.1.3"} {
		result, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "gateway_ip_add", Arguments: map[string]any{"cidr": ip, "comment": "test VM"}})
		if err != nil || result.IsError != (ip != "100.65.1.3") {
			t.Fatalf("add %s: %+v %v", ip, result, err)
		}
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("mcp exit = %d, stderr = %q", code, stderr.String())
		}
	case <-ctx.Done():
		t.Fatal("mcp server did not exit after client EOF")
	}
}
