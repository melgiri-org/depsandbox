#!/bin/bash

tar -zxvf rootfs.tar.gz

set -e

ROOT_DIR="./root"

chown -R 0:0 "$ROOT_DIR"
