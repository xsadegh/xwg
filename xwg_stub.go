//go:build !linux

package main

import (
	"fmt"
	"log/slog"

	"github.com/cilium/ebpf/link"
)

func run(_ *slog.Logger, _ options, _, _ uint64, _ link.XDPAttachFlags) error {
	return fmt.Errorf("xwg requires linux (eBPF XDP/TC)")
}
