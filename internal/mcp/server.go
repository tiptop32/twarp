// Package mcp exposes gateway network state through Model Context Protocol tools.
package mcp

import (
	"context"
	"net/netip"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tiptop32/twarp/internal/app"
)

type addInput struct {
	CIDR    string `json:"cidr" jsonschema:"required IP address or CIDR prefix; domain names are not accepted"`
	Comment string `json:"comment" jsonschema:"required short description of the host or network"`
}

type addOutput struct {
	Status         string   `json:"status"`
	CIDR           string   `json:"cidr"`
	CoveredBy      string   `json:"covered_by,omitempty"`
	Warnings       []string `json:"warnings"`
	SingBoxRunning bool     `json:"singbox_running"`
	Note           string   `json:"note"`
}

type removeInput struct {
	CIDR string `json:"cidr" jsonschema:"required IP address or CIDR prefix; domain names are not accepted"`
}

type removeOutput struct {
	Status         string `json:"status"`
	CIDR           string `json:"cidr"`
	SingBoxRunning bool   `json:"singbox_running"`
	Note           string `json:"note"`
}

type listInput struct{}

type listEntry struct {
	CIDR    string `json:"cidr"`
	Comment string `json:"comment"`
	AddedBy string `json:"added_by"`
	AddedAt string `json:"added_at"`
}

type listOutput struct {
	CIDRs         []listEntry `json:"cidrs"`
	AllowedRanges []string    `json:"allowed_ranges"`
}

// NewServer constructs the twarp MCP server and registers its gateway tools.
func NewServer(load func() (*app.Gateway, error), version string) *sdk.Server {
	server := sdk.NewServer(&sdk.Implementation{Name: "twarp", Version: version}, nil)
	sdk.AddTool(server, &sdk.Tool{
		Name: "gateway_ip_add",
		Description: "Add an IP address or CIDR to networks reached through the SOCKS gateway (for example, a new VM). " +
			"Domain names are not accepted. The CIDR must be inside an allowed range returned by gateway_ip_list, " +
			"and broad ranges are rejected. Changes are applied without restarting sing-box.",
	}, func(ctx context.Context, _ *sdk.CallToolRequest, input addInput) (*sdk.CallToolResult, addOutput, error) {
		gateway, err := load()
		if err != nil {
			return nil, addOutput{}, err
		}
		result, err := gateway.AddGatewayCIDR(ctx, app.AddGatewayRequest{CIDR: input.CIDR, Comment: input.Comment})
		if err != nil {
			return nil, addOutput{}, err
		}
		return nil, addOutput{
			Status:         string(result.Status),
			CIDR:           result.CIDR.String(),
			CoveredBy:      prefixString(result.CoveredBy),
			Warnings:       nonNil(result.Warnings),
			SingBoxRunning: result.SingBoxRunning,
			Note:           mutationNote(gateway.Installed()),
		}, nil
	})
	sdk.AddTool(server, &sdk.Tool{
		Name: "gateway_ip_remove",
		Description: "Remove an IP address or CIDR from networks reached through the SOCKS gateway. " +
			"Domain names are not accepted. Use gateway_ip_list to inspect configured CIDRs and allowed ranges. " +
			"Changes are applied without restarting sing-box.",
	}, func(ctx context.Context, _ *sdk.CallToolRequest, input removeInput) (*sdk.CallToolResult, removeOutput, error) {
		gateway, err := load()
		if err != nil {
			return nil, removeOutput{}, err
		}
		result, err := gateway.RemoveGatewayCIDR(ctx, input.CIDR)
		if err != nil {
			return nil, removeOutput{}, err
		}
		return nil, removeOutput{
			Status:         string(result.Status),
			CIDR:           result.CIDR.String(),
			SingBoxRunning: result.SingBoxRunning,
			Note:           mutationNote(gateway.Installed()),
		}, nil
	})
	sdk.AddTool(server, &sdk.Tool{
		Name: "gateway_ip_list",
		Description: "List IP/CIDR networks reached through the SOCKS gateway and the allowed ranges for gateway_ip_add. " +
			"These tools accept IP addresses and CIDRs, not domain names; changes apply without restarting sing-box.",
	}, func(ctx context.Context, _ *sdk.CallToolRequest, _ listInput) (*sdk.CallToolResult, listOutput, error) {
		gateway, err := load()
		if err != nil {
			return nil, listOutput{}, err
		}
		allowedRanges := gateway.AllowedRanges()
		entries, err := gateway.ListGatewayCIDRs(ctx)
		if err != nil {
			return nil, listOutput{}, err
		}
		output := listOutput{
			CIDRs:         make([]listEntry, 0, len(entries)),
			AllowedRanges: make([]string, 0, len(allowedRanges)),
		}
		for _, entry := range entries {
			output.CIDRs = append(output.CIDRs, listEntry{
				CIDR:    entry.CIDR.String(),
				Comment: entry.Comment,
				AddedBy: entry.AddedBy,
				AddedAt: entry.AddedAt.UTC().Format(time.RFC3339),
			})
		}
		for _, allowed := range allowedRanges {
			output.AllowedRanges = append(output.AllowedRanges, allowed.String())
		}
		return nil, output, nil
	})
	return server
}

func mutationNote(installed bool) string {
	if installed {
		return "written; sing-box reloads within ~1s"
	}
	return "saved; twarp is not installed yet, sudo twarp install will apply it"
}

func prefixString(prefix netip.Prefix) string {
	if !prefix.IsValid() {
		return ""
	}
	return prefix.String()
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
