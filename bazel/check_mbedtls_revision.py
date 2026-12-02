# SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Verify Bazel uses the mbedtls-rs revision declared by Cargo."""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FULL_GIT_REVISION = re.compile(r"[0-9a-f]{40}")


def cargo_revision() -> str:
    """Read the authoritative mbedtls-rs revision from Cargo.toml."""
    with (ROOT / "Cargo.toml").open("rb") as cargo_toml:
        manifest = tomllib.load(cargo_toml)

    dependency = manifest["workspace"]["dependencies"]["mbedtls-rs"]
    return dependency["rev"]


def bazel_revision(module_path: Path) -> str:
    """Read the mbedtls-rs source archive revision from a Bazel module."""
    module = module_path.read_text(encoding="utf-8")
    for archive in re.findall(r"http_archive\((.*?)\n\)", module, re.DOTALL):
        if re.search(r'name\s*=\s*"mbedtls-rs"', archive):
            prefix = re.search(r'strip_prefix\s*=\s*"mbedtls-rs-([^"]+)"', archive)
            urls = re.findall(r'"(https://[^"]+)"', archive)
            if not prefix or not urls:
                break
            commit = prefix.group(1)
            # The archive URL and strip_prefix are edited by hand, so both must name the commit.
            for url in urls:
                if not url.endswith(f"/{commit}.tar.gz"):
                    raise ValueError(
                        f"{module_path} mbedtls-rs URL does not match strip_prefix {commit}: {url}"
                    )
            return commit

    raise ValueError(f"{module_path} has no strip_prefix and URL for the mbedtls-rs http_archive")


def main() -> None:
    """Fail when Bazel does not use Cargo's mbedtls-rs revision."""
    cargo_rev = cargo_revision()
    bazel_rev = bazel_revision(ROOT / "MODULE.bazel")
    vendor_test_rev = bazel_revision(ROOT / "bazel/vendor-consumer-test/MODULE.bazel")

    if not FULL_GIT_REVISION.fullmatch(cargo_rev):
        raise ValueError(f"Cargo.toml mbedtls-rs rev is not a full Git revision: {cargo_rev}")
    if not FULL_GIT_REVISION.fullmatch(bazel_rev):
        raise ValueError(f"MODULE.bazel mbedtls-rs commit is not a full Git revision: {bazel_rev}")
    if bazel_rev != cargo_rev:
        raise ValueError(
            "MODULE.bazel mbedtls-rs commit does not match Cargo.toml rev: "
            f"{bazel_rev} != {cargo_rev}"
        )
    if vendor_test_rev != cargo_rev:
        raise ValueError(
            "Vendor consumer mbedtls-rs commit does not match Cargo.toml rev: "
            f"{vendor_test_rev} != {cargo_rev}"
        )


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError) as error:
        print(f"::error::{error}", file=sys.stderr)
        raise SystemExit(1) from error
