# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied. dast reads SARIF reports and runs
# no scanner yet; ZAP and Nuclei will run in dast-agent, not in this image (ADR 0037).
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV DAST_DB=/data/dast.db
VOLUME /data
EXPOSE 8080
