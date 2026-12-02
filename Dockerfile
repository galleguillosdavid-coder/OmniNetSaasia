FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -ldflags "-s -w" -o /out/netpulse ./cmd/netpulse

FROM alpine:3.21
WORKDIR /app
RUN apk add --no-cache ca-certificates iproute2 iputils
COPY --from=builder /out/netpulse /usr/local/bin/netpulse
EXPOSE 8770 53553/udp 53553/tcp 1080 51877/udp
CMD ["netpulse", "serve", "--host", "0.0.0.0", "--port", "8770"]
