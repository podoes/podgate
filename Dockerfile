# syntax=docker/dockerfile:1
# Build:  docker build -t podgate .
# The image also holds `podgate-provider`: run it with --entrypoint /usr/local/bin/podgate-provider.
# Run:    docker run --rm -p 8080:8080 -v podgate-admin:/run/podgate podgate

# Same Debian release as the runtime stage: a newer builder links against a newer glibc than
# distroless/cc-debian12 ships (2.36), and on aarch64 that makes the binary refuse to start.
FROM rust:1.100-slim-bookworm AS build
# Pingora's zlib-ng build needs cmake, make and a C++ compiler (the slim image has none).
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake g++ make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p podgate -p podgate-provider
# The runtime image has no shell, so the admin socket directory is made here and copied over.
RUN mkdir -p /out/run/podgate

# distroless/cc has glibc and libgcc, which the default Rust target needs. No shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/podoes/podgate"
COPY --from=build /src/target/release/podgate /usr/local/bin/podgate
COPY --from=build /src/target/release/podgate-provider /usr/local/bin/podgate-provider
COPY --from=build --chown=nonroot:nonroot /out/run/podgate /run/podgate
# The service binds loopback by default; a container must listen on all interfaces.
ENV PROXY_ADDR=0.0.0.0:8080 \
    ADMIN_SOCKET=/run/podgate/admin.sock \
    LOG_FORMAT=json
EXPOSE 8080
USER nonroot
# No HEALTHCHECK: distroless has no shell, curl or wget to run one. The admin API is a unix
# socket, so share /run/podgate as a volume with the PaaS agent, which calls `GET /healthz`
# (liveness) and `GET /readyz` (readiness) there.
ENTRYPOINT ["/usr/local/bin/podgate"]
