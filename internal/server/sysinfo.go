package server

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var processStart = time.Now()

type hostMetrics struct {
	UptimeSeconds int64
	MemAllocMB    float64
	SysMemTotalMB float64
	SysMemUsedMB  float64
	SysMemPercent float64
	LoadAvg       string
}

func collectHostMetrics() hostMetrics {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	m := hostMetrics{
		UptimeSeconds: int64(time.Since(processStart).Seconds()),
		MemAllocMB:    float64(ms.Alloc) / (1024 * 1024),
		LoadAvg:       "N/A",
	}

	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/uptime"); err == nil {
			fields := strings.Fields(string(raw))
			if len(fields) > 0 {
				if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
					m.UptimeSeconds = int64(v)
				}
			}
		}
		if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
			fields := strings.Fields(string(raw))
			if len(fields) >= 3 {
				m.LoadAvg = strings.Join(fields[:3], " ")
			}
		}
		if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
			var totalKB, availKB float64
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, "MemTotal:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						totalKB, _ = strconv.ParseFloat(fields[1], 64)
					}
				} else if strings.HasPrefix(line, "MemAvailable:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						availKB, _ = strconv.ParseFloat(fields[1], 64)
					}
				}
			}
			if totalKB > 0 {
				m.SysMemTotalMB = totalKB / 1024
				m.SysMemUsedMB = (totalKB - availKB) / 1024
				m.SysMemPercent = (m.SysMemUsedMB / m.SysMemTotalMB) * 100
			}
		}
	}

	return m
}
