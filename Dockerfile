# Stage 1: Build static C++26 binary with Clang
FROM alpine:latest AS builder
RUN apk add --no-cache clang lld make libc++-static musl-dev linux-headers
WORKDIR /app
COPY . .
RUN make release CXX=clang++

# Stage 2: Empty runtime image
FROM scratch
COPY --from=builder /app/resolver /resolver

RUN apk add --no-cache clang lld make libc++-static musl-dev linux-headers asio-dev

EXPOSE 53/udp
EXPOSE 53/tcp

ENTRYPOINT ["/resolver"]
