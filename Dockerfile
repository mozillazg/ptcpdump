# .github/build.Dockerfile
FROM quay.io/ptcpdump/develop:20261213.030555@sha256:0828a6a504d7f9b5bb7c7334e03448840b60f3daad373476b13dab49f103f1da AS build
WORKDIR /app
COPY . .
RUN make build

FROM busybox:latest@sha256:2d0d9169fc0a3269ef05f24de738404f8dea709fa115a63d6c24190d6a452082
WORKDIR /ptcpdump
COPY --from=build /app/ptcpdump /usr/local/bin/
