CLANG ?= clang
GO ?= go
GO_BIN := main

all: generate build

generate:
	cd user && $(GO) generate ./...

build:
	$(GO) build -o $(GO_BIN) ./user

run: generate build
	sudo ./$(GO_BIN)

clean:
	rm -f $(GO_BIN)
	rm -f */test_bpf*.go
	rm -f */test_bpf*.o

.PHONY: all generate build clean