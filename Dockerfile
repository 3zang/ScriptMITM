# syntax=docker/dockerfile:1

FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/scriptmitmd ./cmd/scriptmitmd

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iproute2 iptables nftables \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/scriptmitmd /usr/local/bin/scriptmitmd
RUN mkdir -p /data && chmod 700 /data
VOLUME ["/data"]
EXPOSE 8080 15080 15443
ENTRYPOINT ["/usr/local/bin/scriptmitmd"]