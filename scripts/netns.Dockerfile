FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
RUN apt-get update \
  && apt-get install --yes --no-install-recommends ca-certificates curl git openssl xz-utils \
  && rm -rf /var/lib/apt/lists/*
RUN curl --fail --silent --show-error --location --output /tmp/node.tar.xz https://nodejs.org/dist/v24.21.0/node-v24.21.0-linux-x64.tar.xz \
  && echo 'fd8e59d5a511510f6a298afb548f18c7d2b1be404d8b4a27d94fbe49f56cb2d6  /tmp/node.tar.xz' | sha256sum --check --strict \
  && tar --extract --xz --file /tmp/node.tar.xz --directory /usr/local --strip-components 1 --no-same-owner \
  && rm /tmp/node.tar.xz
RUN npm install --global pnpm@10.22.0 \
  && npm cache clean --force
