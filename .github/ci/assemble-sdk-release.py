"""Assemble the release from the exact successful native qualification jobs."""
import hashlib
import json
import os
from pathlib import Path
from posixpath import join, normpath
import shutil
import tarfile

root = Path(__file__).resolve().parents[2]
version = json.loads((root / "slate.json").read_text())["version"]
source = os.environ["GITHUB_SHA"]
base = os.environ["SALTS_BASE_VERSION"]
cache_source = os.environ["VCPKG_CACHE_SOURCE"]
matrix = json.loads((root / ".github/ci/sdk-matrix.json").read_text())["include"]
dist = root / "dist"
dist.mkdir()
sdks = []
targets = ("cnet", "salts_crypto", "cnet_sctp_wire", "cnet_sctp_session", "cnet_sctp_dtls")
for row in matrix:
    rid = row["rid"]
    artifact = root / "build/qualified-sdk" / f"salts-cnet-sdk-{rid}-{source}" / "salts-cnet-sdk.tar"
    with tarfile.open(artifact, "r:") as archive:
        paths = {member.name.removeprefix("./") for member in archive.getmembers()}
        member, = (m for m in archive.getmembers() if m.name in ("salts-cnet-sdk-manifest.json", "./salts-cnet-sdk-manifest.json") and m.isfile())
        with archive.extractfile(member) as stream:
            embedded = json.loads(stream.read().decode("utf-8-sig"))
        for target in targets:
            directory = f"share/slate/{target}"
            with archive.extractfile(f"{directory}/pkg.json") as stream:
                package = json.load(stream)
            if (package["name"], package["version"], package["os"], package["arch"]) != (
                target, version, *row["platform"].rsplit("-", 1)
            ):
                raise ValueError(f"{rid}: unexpected Slate metadata for {target}")
            dependencies = package.get("dependencyVersions", {})
            if any(dependency_version != base for dependency_version in dependencies.values()):
                raise ValueError(f"{rid}: {target} requires a different SaltsBase version")
            if target in ("cnet", "salts_crypto"):
                if package.get("linkage") != "shared" or dependencies.get("salts") != base:
                    raise ValueError(f"{rid}: {target} lost its shared linkage or Base dependency")
            public = package["public"]
            libraries = [lib for lib in public["libs"] if "/" in lib or "\\" in lib]
            links = public["includeDirs"] + public["libDirs"] + libraries + package["runtimeBins"]
            for link in links:
                if normpath(join(directory, link)) not in paths:
                    raise ValueError(f"{rid}: {target} references missing SDK file {link}")
    expected = {
        "schema": 1, "version": version, "source": source, "profile": rid,
        "triplet": row["triplet"], "compiler": row["compiler"], "preset": row["preset"],
        "base_version": base, "cache_source": cache_source, "native_tests": row["tests"] is not None,
    }
    if embedded != expected:
        raise ValueError(f"{rid}: SDK manifest does not match the qualification inputs")
    if not row["package"]:
        continue
    target = dist / f"salts-cnet-{version}-{rid}.tar"
    shutil.copyfile(artifact, target)
    with target.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    sdks.append({"profile": rid, "file": target.name, "sha256": digest,
                 "sizeBytes": target.stat().st_size, "sdk_manifest": embedded})
manifest = {
    "schema": 1, "repository": os.environ["GITHUB_REPOSITORY"], "version": version,
    "tag": f"v{version}", "commit": source,
    "ci": {"runId": os.environ["GITHUB_RUN_ID"], "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"]},
    "base_version": base, "cache_source": cache_source, "sdks": sdks,
}
(dist / f"salts-cnet-{version}-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
with (dist / "SHA256SUMS").open("w", encoding="utf-8") as output:
    for path in sorted(dist.glob("*")):
        if path.name == "SHA256SUMS":
            continue
        with path.open("rb") as stream:
            print(f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  {path.name}", file=output)
print(f"Assembled {len(sdks)} native release profiles for {version} at {source}")
