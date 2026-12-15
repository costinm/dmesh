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
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    cargo build --locked --release --target x86_64-unknown-linux-musl \
    -p lmesh -p mesh-uart -p mesh-tun -p dmeshtui -p android-control

RUN mkdir -p /staging/opt/dmesh/bin /staging/opt/dmesh/share/mesh/schemas/lmesh/1 && \
    for bin in lmesh mesh-uart mesh-tun dmeshtui android-control-cli; do \
        cp "/src/target/x86_64-unknown-linux-musl/release/$bin" "/staging/opt/dmesh/bin/$bin"; \
    done && \
    cp /src/crates/lmesh/resources/tools.json /staging/opt/dmesh/share/mesh/schemas/lmesh/1/tools.json

FROM scratch
COPY --from=build /staging /
ENV PATH=/opt/dmesh/bin
ENTRYPOINT ["/opt/dmesh/bin/lmesh"]
