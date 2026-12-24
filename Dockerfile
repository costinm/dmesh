FROM rust:1-slim-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    musl-tools \
    linux-libc-dev \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sfn /usr/include/linux /usr/include/x86_64-linux-musl/linux \
    && ln -sfn /usr/include/asm-generic /usr/include/x86_64-linux-musl/asm-generic \
    && ln -sfn /usr/include/x86_64-linux-gnu/asm /usr/include/x86_64-linux-musl/asm
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN RUSTFLAGS="-C target-feature=+crt-static" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --locked --release --target x86_64-unknown-linux-musl \
    -p lmesh -p mesh-uart -p mesh-tun -p dmeshtui -p android-control

RUN set -eu; \
    mkdir -p /staging/opt/dmesh/bin /staging/opt/dmesh/share/mesh/schemas/lmesh/1 && \
    for bin in lmesh mesh-uart mesh-tun dmeshtui android-control-cli; do \
        cp "/src/target/x86_64-unknown-linux-musl/release/$bin" "/staging/opt/dmesh/bin/$bin"; \
    done && \
    for bin in lmesh mesh-uart mesh-tun dmeshtui android-control-cli; do \
        p="/staging/opt/dmesh/bin/$bin"; \
        [ -x "$p" ] || { echo "ERROR: missing executable $p" >&2; exit 1; }; \
        readelf -h "$p" >/dev/null; \
        if readelf -lW "$p" | grep -F INTERP >/dev/null; then \
            echo "ERROR: $p has PT_INTERP (dynamic loader)" >&2; exit 1; \
        fi; \
        if readelf -dW "$p" | grep -F '(NEEDED)' >/dev/null; then \
            echo "ERROR: $p has DT_NEEDED dependencies" >&2; exit 1; \
        fi; \
        if readelf -SW "$p" | grep -E '[[:space:]]\.(symtab|debug_)' >/dev/null; then \
            echo "ERROR: $p is not stripped" >&2; exit 1; \
        fi; \
    done && \
    mkdir -p /staging/opt/dmesh/etc/mesh-init /staging/opt/dmesh/share/doc && \
    cp /src/crates/lmesh/resources/tools.json /staging/opt/dmesh/share/mesh/schemas/lmesh/1/tools.json && \
    cp /src/crates/lmesh/mesh-init/lmesh-net.toml /staging/opt/dmesh/etc/mesh-init/lmesh.toml && \
    ln -sfn ../share/mesh/schemas /staging/opt/dmesh/etc/schemas

FROM scratch
COPY --from=build /staging /
ENV PATH=/opt/dmesh/bin
ENTRYPOINT ["/opt/dmesh/bin/lmesh"]
