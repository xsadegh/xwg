//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"go.sadegh.io/xwg/bpf"
)

func run(log *slog.Logger, opts options, rateBytes, burstBytes uint64, xdpFlags link.XDPAttachFlags) error {
	iface, err := net.InterfaceByName(opts.iface)
	if err != nil {
		return fmt.Errorf("lookup interface %s: %w", opts.iface, err)
	}

	if err = rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock limit: %w", err)
	}

	var objects bpf.XWGObjects
	if err = bpf.LoadXWGObjects(&objects, nil); err != nil {
		return fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objects.Close()

	config := bpf.XWGConfig{
		ListenPort:      htons(uint16(opts.port)),
		RateBytesPerSec: rateBytes,
		BurstBytes:      burstBytes,
	}
	if err = objects.ConfigMap.Update(uint32(0), config, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update config map: %w", err)
	}

	xdp, err := link.AttachXDP(link.XDPOptions{
		Program:   objects.XwgFirewall,
		Interface: iface.Index,
		Flags:     xdpFlags,
	})
	if err != nil {
		return fmt.Errorf("attach XDP to %s: %w", iface.Name, err)
	}
	defer func() { _ = xdp.Close() }()

	tc, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   objects.XwgIngress,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		return fmt.Errorf("attach TCX ingress to %s: %w", iface.Name, err)
	}
	defer func() { _ = tc.Close() }()

	log.Info("xwg attached",
		"port", opts.port,
		"mode", opts.mode,
		"iface", iface.Name,
		"rate", formatRate(rateBytes),
		"burst", formatBytes(burstBytes),
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go readConnectionEvents(ctx, objects.ConnectionEvents, log)

	<-ctx.Done()
	return nil
}

func htons(v uint16) uint16 {
	return bits.ReverseBytes16(v)
}

func ntohs(v uint16) uint16 {
	return bits.ReverseBytes16(v)
}

func readConnectionEvents(ctx context.Context, eventsMap *ebpf.Map, log *slog.Logger) {
	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		log.Warn("connection log disabled", "err", err)
		return
	}
	defer func() { _ = rd.Close() }()

	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	for {
		var record ringbuf.Record
		record, err = rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) {
				return
			}
			log.Warn("connection event read failed", "err", err)
			continue
		}

		if len(record.RawSample) < 12 {
			log.Warn("short connection event", "bytes", len(record.RawSample))
			continue
		}

		srcIP := ipv4FromRaw(binary.LittleEndian.Uint32(record.RawSample[0:4]))
		srcPort := ntohs(binary.LittleEndian.Uint16(record.RawSample[8:10]))
		src := netip.AddrPortFrom(srcIP, srcPort)

		log.Info("peer connected from", "src", src.String())
	}
}

func ipv4FromRaw(v uint32) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
