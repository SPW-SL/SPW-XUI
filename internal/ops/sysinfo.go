package ops

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type SystemStats struct {
	OS            string     `json:"os"`
	Arch          string     `json:"arch"`
	CPUCores      int        `json:"cpuCores"`
	CPUPercent    float64    `json:"cpuPercent"`
	LoadAvg       [3]float64 `json:"loadAvg"`
	MemTotal      uint64     `json:"memTotal"`
	MemUsed       uint64     `json:"memUsed"`
	SwapTotal     uint64     `json:"swapTotal"`
	SwapUsed      uint64     `json:"swapUsed"`
	UptimeSec     uint64     `json:"uptimeSec"`
	NetRxBytes    uint64     `json:"netRxBytes"`
	NetTxBytes    uint64     `json:"netTxBytes"`
	NetRxSpeedBps uint64     `json:"netRxSpeedBps"`
	NetTxSpeedBps uint64     `json:"netTxSpeedBps"`
	TCPCount      int        `json:"tcpCount"`
	UDPCount      int        `json:"udpCount"`
	GoHeapBytes   uint64     `json:"goHeapBytes"`
}

var (
	sysMu      sync.Mutex
	prevCPUAll uint64
	prevCPUIdl uint64
	prevNetRx  uint64
	prevNetTx  uint64
	prevNetTS  time.Time
	startedTS  = time.Now()
)

func ReadSystemStats() SystemStats {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	st := SystemStats{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		CPUCores:    runtime.NumCPU(),
		UptimeSec:   uint64(time.Since(startedTS).Seconds()),
		GoHeapBytes: m.Alloc,
	}

	if runtime.GOOS != "linux" {
		st.MemTotal = m.Sys
		st.MemUsed = m.Alloc
		return st
	}

	// /proc/uptime
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				st.UptimeSec = uint64(f)
			}
		}
	}

	// /proc/loadavg
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		for i := 0; i < 3 && i < len(fields); i++ {
			st.LoadAvg[i], _ = strconv.ParseFloat(fields[i], 64)
		}
	}

	// /proc/meminfo
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var memAvail, swapFree uint64
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, _ := strconv.ParseUint(fields[1], 10, 64)
			val *= 1024
			switch fields[0] {
			case "MemTotal:":
				st.MemTotal = val
			case "MemAvailable:":
				memAvail = val
			case "SwapTotal:":
				st.SwapTotal = val
			case "SwapFree:":
				swapFree = val
			}
		}
		if st.MemTotal >= memAvail {
			st.MemUsed = st.MemTotal - memAvail
		}
		if st.SwapTotal >= swapFree {
			st.SwapUsed = st.SwapTotal - swapFree
		}
	}

	// /proc/stat CPU %
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		first := strings.Split(string(b), "\n")[0]
		fields := strings.Fields(first)
		if len(fields) >= 5 && fields[0] == "cpu" {
			var total, idle uint64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 {
					idle += v
				}
			}
			sysMu.Lock()
			if prevCPUAll > 0 && total > prevCPUAll {
				dTotal := float64(total - prevCPUAll)
				dIdle := float64(idle - prevCPUIdl)
				if dTotal > 0 {
					pct := ((dTotal - dIdle) / dTotal) * 100.0
					if pct < 0 {
						pct = 0
					}
					st.CPUPercent = float64(int(pct*10)) / 10.0
				}
			}
			prevCPUAll = total
			prevCPUIdl = idle
			sysMu.Unlock()
		}
	}

	// /proc/net/dev RX/TX
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		var rxTotal, txTotal uint64
		for _, line := range strings.Split(string(b), "\n")[2:] {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			iface := strings.TrimSpace(parts[0])
			if iface == "lo" || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "veth") {
				continue
			}
			fields := strings.Fields(parts[1])
			if len(fields) >= 9 {
				rx, _ := strconv.ParseUint(fields[0], 10, 64)
				tx, _ := strconv.ParseUint(fields[8], 10, 64)
				rxTotal += rx
				txTotal += tx
			}
		}
		st.NetRxBytes = rxTotal
		st.NetTxBytes = txTotal

		sysMu.Lock()
		now := time.Now()
		if !prevNetTS.IsZero() {
			dt := now.Sub(prevNetTS).Seconds()
			if dt >= 0.3 {
				if rxTotal >= prevNetRx {
					st.NetRxSpeedBps = uint64(float64(rxTotal-prevNetRx) / dt)
				}
				if txTotal >= prevNetTx {
					st.NetTxSpeedBps = uint64(float64(txTotal-prevNetTx) / dt)
				}
			}
		}
		prevNetRx = rxTotal
		prevNetTx = txTotal
		prevNetTS = now
		sysMu.Unlock()
	}

	st.TCPCount = countProcNetLines("/proc/net/tcp") + countProcNetLines("/proc/net/tcp6")
	st.UDPCount = countProcNetLines("/proc/net/udp") + countProcNetLines("/proc/net/udp6")
	return st
}

func countProcNetLines(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) <= 1 {
		return 0
	}
	return len(lines) - 1
}
