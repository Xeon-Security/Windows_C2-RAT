.PHONY: all payload server sign test clean

all: payload server

test:
	go vet ./protocol ./server
	go test ./protocol ./server
	GOOS=windows GOARCH=amd64 go vet ./payload

payload:
	mkdir -p dist
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o dist/test.exe ./payload

server:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/c2server ./server

sign: payload
	osslsigncode sign --cert sign_keys/jaja.pfx --key sign_keys/jaja.pfx \
	--passin file:sign_keys/password.txt \
	--in dist/test.exe --out dist/test.exe.tmp
	mv -f dist/test.exe.tmp dist/test.exe

clean:
	rm -rf dist
