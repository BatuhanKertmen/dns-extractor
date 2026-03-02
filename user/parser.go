package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const MAX_DOMAIN_LENGTH = 254

type DnsEvent struct {
	PID    uint32
	Domain [MAX_DOMAIN_LENGTH]byte
}

type Result struct {
	Domain string
	PID    int
}

func parseDNSQuery(raw []byte) (*Result, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty domain")
	}

	var event DnsEvent

	reader := bytes.NewReader(raw)
	if err := binary.Read(reader, binary.LittleEndian, &event); err != nil {
		return nil, fmt.Errorf("failed to decode struct: %w", err)
	}

	var domain string
	data := event.Domain[:]
	i := 0
	for i < len(data) {
		labelLen := int(data[i])

		if labelLen == 0 {
			break
		}

		i++
		if i+labelLen > len(data) {
			break
		}

		if len(domain) > 0 {
			domain += "."
		}

		domain += string(data[i : i+labelLen])
		i += labelLen
	}

	if domain == "" {
		return nil, errors.New("failed to parse wire format domain")
	}

	return &Result{
		Domain: domain,
		PID:    int(event.PID),
	}, nil
}
