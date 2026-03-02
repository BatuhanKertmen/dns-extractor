package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate bpf2go -target bpf test ../bpf/main.bpf.c -- -I../bpf

func getProcessName(pid int) string {
	path := fmt.Sprintf("/proc/%d/comm", pid)

	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}

	return strings.TrimSpace(string(data))
}

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("failed to remove memlock: %v", err)
	}

	objs := testObjects{}
	if err := loadTestObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	filters := attachBPFToInterfaces(&objs)
	defer cleanupFilters(filters)

	logger, _ := NewLogger("/tmp/dns_history.log")
	defer logger.cleanup()

	rd, err := ringbuf.NewReader(objs.Rb)
	if err != nil {
		log.Fatalf("ringbuf reader: %v", err)
	}
	defer rd.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	go func() {
		<-ctx.Done()
		rd.Close()
	}()

	fmt.Println("Waiting for DNS traffic... (Ctrl+C to stop)")

	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break
			}
			continue
		}

		result, err := parseDNSQuery(record.RawSample)
		if err != nil {
			continue
		}
		procName := getProcessName(result.PID)

		logger.Log(result.PID, procName, result.Domain)
	}
}
