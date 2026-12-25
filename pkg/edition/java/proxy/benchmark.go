package proxy

import (
	"context"
	"math"
	"slices"
	"strings"
	"time"

	"go.minekube.com/gate/pkg/edition/java/lite"
)

// RouteBenchmarkRequest configures a multi-outbound route benchmark probe.
type RouteBenchmarkRequest struct {
	Target      string   `json:"target"`
	Outbounds   []string `json:"outbounds,omitempty"`
	Samples     int      `json:"samples,omitempty"`
	VirtualHost string   `json:"virtualHost,omitempty"`
	ResolveSRV  bool     `json:"resolveSRV,omitempty"`
}

// RouteBenchmarkCandidateResult holds measured TCP + SLP benchmark metrics for one outbound.
type RouteBenchmarkCandidateResult struct {
	Outbound     string   `json:"outbound"`
	OutboundType string   `json:"outboundType"`
	Backend      string   `json:"backend"`
	DialedAddr   string   `json:"dialedAddr"`
	Reachable    bool     `json:"reachable"`
	Samples      int      `json:"samples"`
	Succeeded    int      `json:"succeeded"`
	Failed       int      `json:"failed"`
	LossPercent  float64  `json:"lossPercent"`
	TCPMinMs     *float64 `json:"tcpMinMs"`
	TCPAvgMs     *float64 `json:"tcpAvgMs"`
	TCPMaxMs     *float64 `json:"tcpMaxMs"`
	JitterMs     *float64 `json:"jitterMs"`
	SLPAvgMs     *float64 `json:"slpAvgMs"`
	Score        float64  `json:"score"`
	Recommended  bool     `json:"recommended"`
	Error        string   `json:"error,omitempty"`
}

// RouteBenchmarkResponse is served by POST /extra/v1/routing/benchmark.
type RouteBenchmarkResponse struct {
	CheckedAt           string                          `json:"checkedAt"`
	DurationMs          int64                           `json:"durationMs"`
	Target              string                          `json:"target"`
	RecommendedOutbound *string                         `json:"recommendedOutbound"`
	Candidates          []RouteBenchmarkCandidateResult `json:"candidates"`
}

// RunRouteBenchmark probes target across candidate outbounds using real TCP + Minecraft SLP handshakes.
func (lm *ListenerManager) RunRouteBenchmark(ctx context.Context, req RouteBenchmarkRequest) RouteBenchmarkResponse {
	startTotal := time.Now()
	samples := req.Samples
	if samples <= 0 {
		samples = 3
	}
	if samples > 10 {
		samples = 10
	}

	target := strings.TrimSpace(req.Target)
	dialAddr, targetHost, targetPort := lite.DefaultDNSCache().ResolveBackend(ctx, target, req.ResolveSRV, 0)
	slpHost := targetHost
	if strings.TrimSpace(req.VirtualHost) != "" && req.VirtualHost != "*" {
		slpHost = strings.TrimSpace(req.VirtualHost)
	}

	om := lm.outbounds
	if om == nil {
		om = lite.NewOutboundManager(nil)
	}

	candidateNames := req.Outbounds
	if len(candidateNames) == 0 {
		specs := om.List()
		candidateNames = make([]string, 0, len(specs))
		for _, sp := range specs {
			candidateNames = append(candidateNames, sp.Name)
		}
	}

	results := make([]RouteBenchmarkCandidateResult, 0, len(candidateNames))
	for _, rawName := range candidateNames {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		spec, exists := om.Get(name)
		obType := spec.Type
		if obType == "" {
			obType = "direct"
		}
		res := RouteBenchmarkCandidateResult{
			Outbound:     name,
			OutboundType: obType,
			Backend:      target,
			DialedAddr:   dialAddr,
			Samples:      samples,
		}
		if !exists {
			res.Failed = samples
			res.LossPercent = 100
			res.Error = "outbound not configured"
			results = append(results, res)
			continue
		}

		var tcpRtts []float64
		var slpRtts []float64
		var lastErr string

		for i := 0; i < samples; i++ {
			t0 := time.Now()
			conn, err := om.DialContext(ctx, name, dialAddr, 3*time.Second)
			tcpMs := float64(time.Since(t0).Microseconds()) / 1000.0
			if err != nil {
				res.Failed++
				lastErr = err.Error()
				continue
			}
			res.Succeeded++
			tcpRtts = append(tcpRtts, tcpMs)

			_, slpMs, slpErr := probeMinecraftSLP(conn, slpHost, targetPort)
			if slpErr == nil {
				slpRtts = append(slpRtts, slpMs)
			} else if lastErr == "" {
				lastErr = slpErr.Error()
			}
			_ = conn.Close()
		}

		res.Reachable = res.Succeeded > 0
		res.LossPercent = round1(float64(res.Failed) / float64(samples) * 100.0)
		if len(tcpRtts) > 0 {
			minV, maxV, sumV := tcpRtts[0], tcpRtts[0], 0.0
			for _, v := range tcpRtts {
				if v < minV {
					minV = v
				}
				if v > maxV {
					maxV = v
				}
				sumV += v
			}
			avgV := sumV / float64(len(tcpRtts))
			minR, avgR, maxR := round1(minV), round1(avgV), round1(maxV)
			res.TCPMinMs = &minR
			res.TCPAvgMs = &avgR
			res.TCPMaxMs = &maxR

			if len(tcpRtts) > 1 {
				devSum := 0.0
				for _, v := range tcpRtts {
					devSum += math.Abs(v - avgV)
				}
				jit := round1(devSum / float64(len(tcpRtts)))
				res.JitterMs = &jit
			} else {
				zero := 0.0
				res.JitterMs = &zero
			}
		}
		if len(slpRtts) > 0 {
			sum := 0.0
			for _, v := range slpRtts {
				sum += v
			}
			avg := round1(sum / float64(len(slpRtts)))
			res.SLPAvgMs = &avg
		}
		if lastErr != "" && (res.Failed > 0 || len(slpRtts) == 0) {
			res.Error = lastErr
		}
		res.Score = computeBenchmarkScore(res)
		results = append(results, res)
	}

	slices.SortStableFunc(results, func(a, b RouteBenchmarkCandidateResult) int {
		if a.Score > b.Score {
			return -1
		}
		if a.Score < b.Score {
			return 1
		}
		return strings.Compare(a.Outbound, b.Outbound)
	})

	var recommended *string
	if len(results) > 0 && results[0].Reachable {
		results[0].Recommended = true
		rec := results[0].Outbound
		recommended = &rec
	}

	return RouteBenchmarkResponse{
		CheckedAt:           time.Now().UTC().Format(time.RFC3339),
		DurationMs:          time.Since(startTotal).Milliseconds(),
		Target:              target,
		RecommendedOutbound: recommended,
		Candidates:          results,
	}
}

func computeBenchmarkScore(r RouteBenchmarkCandidateResult) float64 {
	if !r.Reachable {
		return 0
	}
	successRatio := float64(r.Succeeded) / float64(r.Samples)
	score := successRatio * 60.0

	if r.TCPAvgMs != nil {
		// 0ms -> 25 pts, 250ms+ -> 0 pts
		latPts := math.Max(0, 25.0-(*r.TCPAvgMs/10.0))
		score += latPts
	}
	if r.JitterMs != nil {
		// 0ms -> 10 pts, 50ms+ -> 0 pts
		jitPts := math.Max(0, 10.0-(*r.JitterMs/5.0))
		score += jitPts
	}
	if r.SLPAvgMs != nil {
		score += 5.0
	}
	return round1(math.Max(0, math.Min(100, score)))
}
