package main

import (
	"flag"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/link"
)

type options struct {
	port  int
	rate  string
	mode  string
	burst string
	iface string
}

func main() {
	log := NewLogger(os.Stderr, nil)

	opts := parseFlags()
	if opts.iface == "" {
		fatalUsage("missing required --interface/-i")
	}
	if opts.port <= 0 || opts.port > 65535 {
		fatalUsage(fmt.Sprintf("invalid --port/-p %d", opts.port))
	}

	rateBytes, err := ParseBytesPerSecond(opts.rate)
	if err != nil {
		fatalUsage(fmt.Sprintf("invalid --rate/-r: %v", err))
	}

	burstBytes, err := parseBurst(opts.burst, rateBytes)
	if err != nil {
		fatalUsage(fmt.Sprintf("invalid --burst/-b: %v", err))
	}

	xdpFlags, err := parseMode(opts.mode)
	if err != nil {
		fatalUsage(fmt.Sprintf("invalid --mode/-m: %v", err))
	}

	if err = run(log, opts, rateBytes, burstBytes, xdpFlags); err != nil {
		fatal(log, err.Error())
	}
}

func parseFlags() options {
	var opts options

	flag.IntVar(&opts.port, "port", 51820, "remote WireGuard UDP port")
	flag.IntVar(&opts.port, "p", 51820, "shorthand for --port")
	flag.StringVar(&opts.iface, "interface", "", "ingress interface (required)")
	flag.StringVar(&opts.iface, "i", "", "shorthand for --interface")
	flag.StringVar(&opts.rate, "rate", "2Mbps", "ingress rate per client endpoint")
	flag.StringVar(&opts.rate, "r", "2Mbps", "shorthand for --rate")
	flag.StringVar(&opts.burst, "burst", "", "ingress burst size, default one second of rate")
	flag.StringVar(&opts.burst, "b", "", "shorthand for --burst")
	flag.StringVar(&opts.mode, "mode", "auto", "XDP mode: auto, driver, generic, offload")
	flag.StringVar(&opts.mode, "m", "auto", "shorthand for --mode")

	flag.Usage = func() {
		_, _ = fmt.Fprint(os.Stderr, "usage: xwg -i <iface> [-p port] [-r rate] [-b burst] [-m mode]\n\n")
		_, _ = fmt.Fprint(os.Stderr, "  example: xwg -i eth0 -p 51820 -r 2Mbps\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	return opts
}

func parseMode(mode string) (link.XDPAttachFlags, error) {
	switch strings.ToLower(mode) {
	case "", "auto":
		return 0, nil
	case "driver", "native":
		return link.XDPDriverMode, nil
	case "generic", "skb":
		return link.XDPGenericMode, nil
	case "offload", "hw":
		return link.XDPOffloadMode, nil
	default:
		return 0, fmt.Errorf("unknown mode %q", mode)
	}
}

func parseBurst(s string, rateBytes uint64) (uint64, error) {
	if strings.TrimSpace(s) == "" {
		if rateBytes == 0 {
			return 0, nil
		}
		return rateBytes, nil
	}
	return ParseBytes(s)
}

func formatRate(bytesPerSec uint64) string {
	if bytesPerSec == 0 {
		return "unlimited"
	}
	bitsPerSec := float64(bytesPerSec * 8)
	switch {
	case bitsPerSec >= 1_000_000_000:
		return fmt.Sprintf("%.2fGbps", bitsPerSec/1_000_000_000)
	case bitsPerSec >= 1_000_000:
		return fmt.Sprintf("%.2fMbps", bitsPerSec/1_000_000)
	case bitsPerSec >= 1_000:
		return fmt.Sprintf("%.2fKbps", bitsPerSec/1_000)
	default:
		return fmt.Sprintf("%dbps", bytesPerSec*8)
	}
}

func formatBytes(v uint64) string {
	switch {
	case v >= 1024*1024*1024:
		return fmt.Sprintf("%.2fGiB", float64(v)/(1024*1024*1024))
	case v >= 1024*1024:
		return fmt.Sprintf("%.2fMiB", float64(v)/(1024*1024))
	case v >= 1024:
		return fmt.Sprintf("%.2fKiB", float64(v)/1024)
	default:
		return fmt.Sprintf("%dB", v)
	}
}

func ParseBytesPerSecond(s string) (uint64, error) {
	value, suffix, err := splitNumberSuffix(s)
	if err != nil {
		return 0, err
	}

	if suffix == "" {
		return checkedUint64(value, "bytes/sec")
	}

	m, b, ok := rateSuffix(suffix)
	if !ok {
		return 0, fmt.Errorf("unsupported rate unit %q", suffix)
	}

	bps := value * m
	if b {
		bps /= 8
	}
	return checkedUint64(bps, "bytes/sec")
}

func ParseBytes(s string) (uint64, error) {
	value, suffix, err := splitNumberSuffix(s)
	if err != nil {
		return 0, err
	}

	if suffix == "" {
		return checkedUint64(value, "bytes")
	}

	mult, ok := byteSuffix(suffix)
	if !ok {
		return 0, fmt.Errorf("unsupported byte unit %q", suffix)
	}

	return checkedUint64(value*mult, "bytes")
}

func splitNumberSuffix(s string) (float64, string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, "", fmt.Errorf("empty value")
	}

	idx := 0
	for idx < len(s) {
		if !((s[idx] >= '0' && s[idx] <= '9') || s[idx] == '.') {
			break
		}
		idx++
	}

	if idx == 0 {
		return 0, "", fmt.Errorf("missing numeric value in %q", s)
	}

	value, err := strconv.ParseFloat(s[:idx], 64)
	if err != nil {
		return 0, "", err
	}
	if value < 0 {
		return 0, "", fmt.Errorf("value must be non-negative")
	}

	return value, strings.TrimSpace(s[idx:]), nil
}

func rateSuffix(s string) (mult float64, bits bool, ok bool) {
	switch s {
	case "bps", "bit/s", "bits/s":
		return 1, true, true
	case "Kbps", "kbps", "kbit/s", "kbits/s":
		return 1000, true, true
	case "Mbps", "mbps", "mbit/s", "mbits/s":
		return 1000 * 1000, true, true
	case "Gbps", "gbps", "gbit/s", "gbits/s":
		return 1000 * 1000 * 1000, true, true
	case "Bps", "B/s", "byte/s", "bytes/s":
		return 1, false, true
	case "KBps", "KB/s":
		return 1000, false, true
	case "MBps", "MB/s":
		return 1000 * 1000, false, true
	case "GBps", "GB/s":
		return 1000 * 1000 * 1000, false, true
	case "KiBps", "KiB/s":
		return 1024, false, true
	case "MiBps", "MiB/s":
		return 1024 * 1024, false, true
	case "GiBps", "GiB/s":
		return 1024 * 1024 * 1024, false, true
	default:
		return 0, false, false
	}
}

func byteSuffix(s string) (float64, bool) {
	switch s {
	case "B", "byte", "bytes":
		return 1, true
	case "KB", "kb":
		return 1000, true
	case "MB", "mb":
		return 1000 * 1000, true
	case "GB", "gb":
		return 1000 * 1000 * 1000, true
	case "KiB", "kib":
		return 1024, true
	case "MiB", "mib":
		return 1024 * 1024, true
	case "GiB", "gib":
		return 1024 * 1024 * 1024, true
	default:
		return 0, false
	}
}

func checkedUint64(v float64, name string) (uint64, error) {
	if math.IsInf(v, 0) || math.IsNaN(v) || v > math.MaxUint64 {
		return 0, fmt.Errorf("%s overflows uint64", name)
	}
	return uint64(math.Round(v)), nil
}

func fatalUsage(msg string) {
	_, _ = fmt.Fprintf(os.Stderr, "xwg: %s\n\n", msg)
	flag.Usage()
	os.Exit(2)
}
