package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

type Logger struct {
	mu           sync.Mutex
	file         *os.File
	lastSeen     map[string]time.Time
	dedupWindow  time.Duration
	ignoredProcs map[string]bool // Added: filtering list
}

func NewLogger(filename string) (*Logger, error) {
	file, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return &Logger{
		file:        file,
		lastSeen:    make(map[string]time.Time),
		dedupWindow: 1 * time.Second,
		ignoredProcs: map[string]bool{
			"systemd-resolve":  true,
			"systemd-resolved": true,
			"resolved":         true, // Some distros name it this
		},
	}, nil
}

func (l *Logger) Log(pid int, procName, domain string) {
	// 1. Filter out known noisy system processes
	if l.ignoredProcs[procName] {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	key := fmt.Sprintf("%d:%s", pid, domain)
	now := time.Now()

	// 2. De-duplicate rapid-fire queries (A and AAAA records)
	if lastTime, exists := l.lastSeen[key]; exists {
		if now.Sub(lastTime) < l.dedupWindow {
			return
		}
	}
	l.lastSeen[key] = now

	// 3. Output to Console and File
	ts := now.Format("15:04:05.000")
	fmt.Printf("[%s] %-15s | PID: %-6d | Query: %s\n", ts, procName, pid, domain)

	logLine := fmt.Sprintf("%s,%d,%s,%s\n", now.Format(time.RFC3339), pid, procName, domain)
	l.file.WriteString(logLine)
}

func (l *Logger) cleanup() {
	now := time.Now()
	for k, t := range l.lastSeen {
		if now.Sub(t) > l.dedupWindow {
			delete(l.lastSeen, k)
		}
	}
}
