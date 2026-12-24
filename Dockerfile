# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS builder
ARG BUILD_TAGS=""
WORKDIR /src
COPY verifier-go/ ./verifier-go/
WORKDIR /src/verifier-go/cmd/attestkit
RUN CGO_ENABLED=0 GOOS=linux go build -tags "${BUILD_TAGS}" -o /out/attestkit .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/attestkit /usr/local/bin/attestkit
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/attestkit"]
