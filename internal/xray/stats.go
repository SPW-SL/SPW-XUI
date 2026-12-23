package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/store"
)

type rawStatsResp struct {
	Stat []struct {
		Name  string `json:"name"`
		Value any    `json:"value"`
	} `json:"stat"`
}

// QueryTrafficDelta invokes `xray api statsquery` against the local Xray gRPC StatsService and resets counters.
func QueryTrafficDelta(xrayBin string, apiPort int) (store.TrafficDelta, error) {
	delta := store.TrafficDelta{
		InboundUp:   make(map[string]int64),
		InboundDown: make(map[string]int64),
		ClientUp:    make(map[string]int64),
		ClientDown:  make(map[string]int64),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	serverAddr := fmt.Sprintf("127.0.0.1:%d", apiPort)
	cmd := exec.CommandContext(ctx, xrayBin, "api", "statsquery", "--server="+serverAddr, "-pattern", "", "-reset")
	out, err := cmd.Output()
	if err != nil {
		return delta, err
	}
	return ParseStatsJSON(out)
}

// ParseStatsJSON parses Xray's protobuf-JSON statsquery output (supporting both string and numeric int64 values).
func ParseStatsJSON(raw []byte) (store.TrafficDelta, error) {
	delta := store.TrafficDelta{
		InboundUp:   make(map[string]int64),
		InboundDown: make(map[string]int64),
		ClientUp:    make(map[string]int64),
		ClientDown:  make(map[string]int64),
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var parsed rawStatsResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return delta, err
	}
	for _, item := range parsed.Stat {
		val := parseAnyInt64(item.Value)
		if val <= 0 {
			continue
		}
		// Format: user>>><email>>>>traffic>>>uplink OR inbound>>><tag>>>>traffic>>>downlink
		parts := strings.Split(item.Name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		kind, name, dir := parts[0], parts[1], parts[3]
		switch kind {
		case "user":
			if dir == "uplink" {
				delta.ClientUp[name] += val
			} else if dir == "downlink" {
				delta.ClientDown[name] += val
			}
		case "inbound":
			if name == "api" {
				continue
			}
			if dir == "uplink" {
				delta.InboundUp[name] += val
			} else if dir == "downlink" {
				delta.InboundDown[name] += val
			}
		}
	}
	return delta, nil
}

func parseAnyInt64(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	case int64:
		return t
	}
	return 0
}
