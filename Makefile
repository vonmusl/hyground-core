GO ?= go
AAR ?= hyground.aar
ANDROID_API ?= 24

.PHONY: all build test vet tidy aar clean

all: build test

build:
	CGO_ENABLED=0 $(GO) build ./...

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

tidy:
	$(GO) mod tidy

# Produce the Android .aar. Requires the Android SDK/NDK and gomobile:
#   go install golang.org/x/mobile/cmd/gomobile@latest
#   gomobile init
aar:
	gomobile bind -target=android -androidapi $(ANDROID_API) -o $(AAR) ./bind

clean:
	rm -f $(AAR) hyground-sources.jar
