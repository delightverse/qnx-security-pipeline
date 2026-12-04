"""Build a synthetic QNX SDP + mkqnximage build dir mirroring the real metadata layout.

Contains no QNX software: every "binary" is a few bytes of made-up content.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path


def _digest(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def add_package(sdp: Path, pkg_id: str, version: str, *, name: str, description: str,
                job: str, files: dict[str, bytes]) -> None:
    meta = sdp / ".packages" / "metadata" / pkg_id / version
    meta.mkdir(parents=True)
    assets = [{"name": f".packages/metadata/{pkg_id}/{version}/assets.list", "meta": "true",
               "size": "1", "digestSHA512": "x"}]
    for rel, data in files.items():
        p = sdp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        assets.append({"name": rel, "arch": "x86_64", "runtime": "true",
                       "size": str(len(data)), "digestSHA512": _digest(data)})
    (meta / "AssetDescriptor.json").write_text(json.dumps({"assets": assets}))
    (meta / "ResourceDescriptor.afd").write_text(json.dumps({
        "id": pkg_id, "name": name, "description": description, "version": version,
        "authorName": "BlackBerry Limited"}))
    (meta / "buildinfo").write_text(
        f"JOB_NAME={job}\nGIT_URL=git@example.invalid:qnx/{pkg_id}.git\nGIT_COMMIT=abc123\n")


def make(root: Path) -> tuple[Path, Path, Path]:
    """Returns (sdp_root, build_dir, first_party_binary)."""
    sdp = root / "qnx805"
    t = "target/qnx/x86_64"
    add_package(sdp, "com.qnx.qnx800.target.security.crypto.openssl3", "3.0.22.00012T202610012115L",
                name="QNX SDP 8.0 Security - Crypto - OpenSSL 3.0.22 Library",
                description="OpenSSL Library, Engine and Modules (3.0.22)",
                job="OSR-openssl-git_br-qnx-sdp8-openssl-3.0.x_be-800",
                files={f"{t}/usr/lib/libcrypto.so.3": b"\x7fELF..OpenSSL 3.0.22 25 Aug 2026..."})
    add_package(sdp, "com.qnx.qnx800.target.net.openSSH", "0.5.1.00009T202608101640L",
                name="QNX SDP 8.0 Networking - OpenSSH", description="Secure shell",
                job="OSR-openssh-git_br-qnx-sdp-master_be-800",
                files={f"{t}/usr/sbin/sshd": b"\x7fELF\x00\x01OpenSSH_10.4p1\x00junk"})
    add_package(sdp, "com.qnx.qnx800.target.net.unbound", "0.6.0.00012T202610012144L",
                name="QNX SDP 8.0 Networking - Unbound", description="DNS resolver",
                job="OSR-unbound-git_br-qnx-sdp-master_be-800",
                files={f"{t}/sbin/unbound": b"\x7fELF no version here"})
    add_package(sdp, "com.qnx.qnx800.target.utils.base.p", "0.0.1.00135T202311191043L",
                name="QNX SDP 8.0 Base utilities p", description="Base utilities",
                job="QNX-utils-base", files={f"{t}/bin/pidin": b"\x7fELF pidin"})
    add_package(sdp, "com.qnx.qnx800.target.tampered", "1.0.0",
                name="Tampered", description="x", job="QNX-tampered",
                files={f"{t}/bin/tampered": b"original"})
    (sdp / t / "bin" / "tampered").write_bytes(b"modified after install")
    # A symlink like libcrypto.so -> libcrypto.so.3 (link not in the package record)
    (sdp / t / "usr/lib/libcrypto.so").symlink_to("libcrypto.so.3")
    # A versioned-library symlink that IS in the package record, with a digest that
    # does not describe the target's bytes (as QNX records links).
    real = b"\x7fELF libxml2 real bytes"
    add_package(sdp, "com.qnx.qnx800.target.base.libxml2", "1.0.0",
                name="libxml2", description="XML library", job="OSR-libxml2-git_br-x",
                files={f"{t}/usr/lib/libxml2.so.16.1.0": real,
                       f"{t}/usr/lib/libxml2.so.16": b"libxml2.so.16.1.0"})
    (sdp / t / "usr/lib/libxml2.so.16").unlink()
    (sdp / t / "usr/lib/libxml2.so.16").symlink_to("libxml2.so.16.1.0")

    fp = root / "proj" / "hello"
    fp.parent.mkdir(parents=True)
    fp.write_bytes(b"\x7fELF hello")

    build = root / "output" / "build"
    build.mkdir(parents=True)
    (root / "local" / "misc_files").mkdir(parents=True)
    (root / "local" / "misc_files" / "ssh_host_ed25519_key").write_text("PRIVATE\n")
    (build / "passwd").write_text("root:x:0:0::/:/bin/sh\n")
    (build / "system.build").write_text(f"""\
# generated
[uid=0 gid=0 perms=755]
bin/sshd=usr/sbin/sshd
lib/libcrypto.so=usr/lib/libcrypto.so
[perms=755] bin/qnxci-hello={fp}
sbin/unbound
bin/pidin
bin/tampered
[perms=444] etc/ssh/sshd_config={{
Port 22   # comment inside content
SshdSessionPath /system/bin/sshd-session
}}
[type=link] bin/sh=/proc/boot/ksh
[gid=0 uid=0 dperms=755 type=dir] var/chroot/sshd
etc/passwd=passwd
var/ssh/ssh_host_ed25519_key=local/misc_files/ssh_host_ed25519_key
lib/libxml2.so.16=usr/lib/libxml2.so.16
[type=link]
bin/cp=toybox
[type=file]
bin/notthere=usr/bin/notthere
""")
    return sdp, build, fp
