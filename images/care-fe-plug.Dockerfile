# syntax=docker/dockerfile:1
# Adds one MFE plug to a care_fe image (variants.yml runs it once per plug):
# the plug is built for /plugs/<name>/ and copied into the SPA's nginx root,
# so the browser loads it from the instance's own origin. care_fe's
# nginx.conf serves existing files as they are and sends .js as
# text/javascript, which module scripts need.
#
# An absolute --base keeps the chunks, CSS and preloads under the plug's
# path instead of the SPA's /assets/.
ARG BASE

FROM node:22-bookworm-slim AS plug
ARG PLUG_REPO
ARG PLUG_SHA
ARG PLUG_NAME
ADD https://github.com/${PLUG_REPO}.git#${PLUG_SHA} /src
WORKDIR /src
# --ignore-scripts: devDependencies like @playwright/test have no business
# running install hooks here.
RUN npm ci --ignore-scripts && npm run build -- --base=/plugs/${PLUG_NAME}/

FROM ${BASE}
ARG PLUG_NAME
COPY --from=plug /src/dist /usr/share/nginx/html/plugs/${PLUG_NAME}
