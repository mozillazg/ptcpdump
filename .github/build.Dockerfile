FROM golang:1.27.5-bookworm@sha256:e79d6c72d735d8597242a0b0d86b0dae30c83688517e4693316de69fef7b8e00
RUN apt update && apt install -y clang gcc flex bison make autoconf \
        gcc-arm-linux-gnueabi libc6-dev-armhf-cross \
        libelf-dev gcc-aarch64-linux-gnu libc6-dev-arm64-cross git && \
    git config --global --add safe.directory /app
WORKDIR /app
