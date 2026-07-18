# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.24 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/shortlink ./cmd/server \
    && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --chown=nonroot:nonroot --from=build /out/shortlink /app/shortlink
COPY --chown=nonroot:nonroot --from=build /out/data /app/data
VOLUME ["/app/data"]
EXPOSE 8080
ENTRYPOINT ["/app/shortlink"]
