# .github/build.Dockerfile
FROM quay.io/ptcpdump/develop:20261213.030555@sha256:0828a6a504d7f9b5bb7c7334e03448840b60f3daad373476b13dab49f103f1da AS build
WORKDIR /app
COPY . .
RUN make build

FROM busybox:latest@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
WORKDIR /ptcpdump
COPY --from=build /app/ptcpdump /usr/local/bin/
