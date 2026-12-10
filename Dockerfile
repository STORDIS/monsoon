# Debian release of the image. It has to match the Debian release of the SONiC host,
# because host binaries (vtysh -> docker, ntpq, cgexec) are mounted into the container.
#   bookworm - SONiC based on Debian 12 (e.g. Enterprise SONiC 4.6)
#   bullseye - SONiC based on Debian 11
ARG DEBIAN_RELEASE=bookworm

FROM python:3.10-${DEBIAN_RELEASE} AS builder

COPY . .
RUN pip3 install "poetry>=2,<3" poetry-plugin-export
RUN poetry export -f requirements.txt -o /home/requirements.txt
RUN cd src/sonic-py-swsssdk && python setup.py build sdist && cd ../..
RUN poetry build
RUN cp dist/sonic_exporter*.tar.gz /home/ && cp src/sonic-py-swsssdk/dist/swsssdk-*.tar.gz /home

FROM python:3.10-slim-${DEBIAN_RELEASE}
ARG DEBIAN_RELEASE

COPY --from=builder /home/requirements.txt /home/requirements.txt
COPY --from=builder /home/*.tar.gz /home/
# Runtime dependencies of the mounted host binaries:
#   bullseye: ntpq (ntp) -> libopts25, libedit2; cgexec -> libcgroup1
#   bookworm: ntpq (ntpsec, python script) -> python3-ntp; cgexec -> libcgroup2
RUN case "${DEBIAN_RELEASE}" in \
        bullseye) HOST_TOOL_DEPS="libopts25 libedit2 libcgroup1" ;; \
        bookworm) HOST_TOOL_DEPS="python3-ntp libcgroup2" ;; \
        *) echo "Unsupported DEBIAN_RELEASE: ${DEBIAN_RELEASE}" >&2 && exit 1 ;; \
    esac \
    && apt-get update && apt-get install -y \
    nano \
    ${HOST_TOOL_DEPS} \
    && rm -rf /var/lib/apt/lists/*
RUN pip3 install --pre -r /home/requirements.txt && pip3 install /home/*.tar.gz && mkdir -p /src && rm /home/*

# Exec form, so that sonic_exporter runs as PID 1 and receives the stop signal itself.
# SIGINT, because Python handles it (KeyboardInterrupt); an unhandled SIGTERM is ignored by
# PID 1, and docker stop would wait 10 s and then kill the container.
STOPSIGNAL SIGINT
CMD ["sonic_exporter"]
