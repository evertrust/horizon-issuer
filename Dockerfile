# syntax=docker/dockerfile:1
# Build the manager binary
FROM golang:1.27 AS builder
ARG TARGETOS
ARG TARGETARCH

WORKDIR /workspace
# Copy the Go Modules manifests
COPY go.mod go.mod
COPY go.sum go.sum
# github.com/evertrust/trustcore is private: pass a token with read access to it as a BuildKit
# secret, never as a build argument, e.g.
#   docker build --secret id=trustcore_token,env=TRUSTCORE_READ_TOKEN .
# The token only lives in the environment of this RUN: it is in no layer and no git config. The
# builder stage holds the module sources: never push it or export its cache to a registry or to
# the GitHub Actions cache. .github/workflows/test-dockerfile.yml builds this file in CI and checks
# that the token is not in the image.
ENV GOPRIVATE=github.com/evertrust/trustcore
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN --mount=type=secret,id=trustcore_token,required=true \
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/trustcore_token)@github.com/evertrust/trustcore.insteadOf" \
    GIT_CONFIG_VALUE_0="https://github.com/evertrust/trustcore" \
    go mod download

# Copy the Go source (relies on .dockerignore to filter)
COPY . .

# Build
# the GOARCH has no default value to allow the binary to be built according to the host where the command
# was called. For example, if we call make docker-build in a local env which has the Apple Silicon M1 SO
# the docker BUILDPLATFORM arg will be linux/arm64 when for Apple x86 it will be linux/amd64. Therefore,
# by leaving it empty we can ensure that the container and binary shipped on it will have the same platform.
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -a -o manager cmd/main.go

# Use distroless as minimal base image to package the manager binary
# Refer to https://github.com/GoogleContainerTools/distroless for more details
FROM gcr.io/distroless/static:nonroot
LABEL org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /
COPY --from=builder /workspace/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
