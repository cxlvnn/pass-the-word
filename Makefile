BINARY := ptw
PACKAGE := ./cmd/ptw
BUILD_FLAGS := -trimpath

.PHONY: all build test race vet fmt interop install clean

all: vet test build

build:
	go build $(BUILD_FLAGS) -o $(BINARY) $(PACKAGE)

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	go fmt ./...

interop: build
	python3 interop/reference.py ./$(BINARY)

install:
	go install $(PACKAGE)

clean:
	rm -f $(BINARY)
	rm -rf dist
