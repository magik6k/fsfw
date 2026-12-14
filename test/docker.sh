#!/bin/sh
# Runs the fsfw test suite inside a throwaway container, as an unprivileged
# user in it. The suite deletes files, kills processes and tries to break out
# of the sandbox; none of that should ever run against a real machine.
#
# The container gets no network (the suite only uses loopback) and three
# things a default one lacks: syscalls for creating namespaces (seccomp), an
# unmasked /proc (so a nested /proc can be mounted), and /dev/fuse.
#
# FSFW_TEST_BASE picks the base image (default alpine:3).
set -e
cd "$(dirname "$0")/.."
CGO_ENABLED=0 go build -o fsfw .
docker build -q --network host ${FSFW_TEST_BASE:+--build-arg BASE=$FSFW_TEST_BASE} -t fsfw-test test >/dev/null
exec docker run --rm --network none \
	--security-opt seccomp=unconfined \
	--security-opt systempaths=unconfined \
	--device /dev/fuse \
	-v "$PWD/fsfw:/usr/local/bin/fsfw:ro" \
	-v "$PWD/test:/test:ro" \
	fsfw-test sh /test/suite.sh "$@"
