FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git build-essential cmake clang pkg-config python3 && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/opt/rustup
ENV CARGO_HOME=/opt/cargo
ENV PATH=/opt/cargo/bin:$PATH
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain none
RUN rustup toolchain install nightly-2025-01-10 --profile minimal --component rustc-dev,rust-src,llvm-tools-preview,clippy,rustfmt

RUN git clone https://github.com/endorlabs/MIRAI.git /opt/MIRAI && git -C /opt/MIRAI checkout aae0a56f91d9a0a62073bb86e7b2c9793cefc24b && cargo +nightly-2025-01-10 install --locked --path /opt/MIRAI/checker

WORKDIR /workspace
