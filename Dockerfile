# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG BUILD_TAGS=""
ARG VERSION="dev"
ARG COMMIT="none"
ARG BUILD_DATE="unknown"
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY verifier-go/ ./verifier-go/
WORKDIR /src/verifier-go/cmd/attestkit
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -tags "${BUILD_TAGS}" \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/attestkit .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/attestkit /usr/local/bin/attestkit
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/attestkit"]
