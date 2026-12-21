"""SONiC VS: read-only status and explicit, single-step cache preparation."""

from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
import zlib

import lab_config


TARGET = "docker-sonic-vs:latest"
DEFAULT_URL = ("https://sonic-build.azurewebsites.net/api/sonic/artifacts"
               "?branchName=master&platform=vs&target=target/docker-sonic-vs.gz")
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
MANUAL = "自定义镜像请由管理员手动准备并核对 MCLAG_VS_IMAGE。"
CONFIRM = "请从可信渠道独立核对完整 SHA-256，确认一致后再导入。"
DOCKER_HINT = "请管理员检查 Docker 服务和访问权限后刷新。"
# Display only. Never trust a cached fingerprint for import.
_last_check = (None, "")


def _settings():
    image = lab_config.get_str("MCLAG_VS_IMAGE", TARGET)
    url = lab_config.get_str("SONIC_VS_URL", DEFAULT_URL)
    digest = lab_config.get_str("SONIC_VS_SHA256", "").lower()
    directory = Path(lab_config.get_str("SONIC_VS_CACHE_DIR", "/var/tmp/sonic"))
    return image, url, digest, directory / "docker-sonic-vs.gz"


def _source(url):
    """Only a fixed HTTPS administrator setting, never a request parameter."""
    if not re.fullmatch(r"https://[!-~]+", url) or any(c in url for c in "\\#"):
        return ""
    try:
        parts = urlsplit(url)
        if parts.username is not None or parts.port not in (None, 443):
            return ""
    except ValueError:
        return ""
    host = parts.hostname or ""
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
        return ""
    return host if parts.netloc.lower() in (host, host + ":443") else ""


def _fingerprint(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("缓存必须是普通文件，不能使用链接。")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _candidate(cache):
    directory = cache.parent
    if not directory.is_absolute() or ".." in directory.parts or directory.resolve() != directory:
        raise RuntimeError("请配置无链接的绝对缓存目录。")
    if directory.exists():
        info = directory.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise RuntimeError("请检查缓存目录属主及写入权限。")
    # The legacy M-LAG repair path automatically loads the standard name.
    pending = cache.with_suffix(".gz.pending")
    _fingerprint(cache)
    return pending if _fingerprint(pending) else cache


def _list_image(image):
    if ":" not in image.rsplit("/", 1)[-1]:
        image += ":latest"
    return ["docker", "image", "ls", "--quiet", "--no-trunc", image]


def inspect_image():
    """No download, directory creation, extraction or hashing during polling."""
    image, url, expected, cache = _settings()
    source = _source(url)
    valid = re.fullmatch(r"[a-z0-9][a-z0-9._/-]*(?::[\w.-]+)?", image, re.ASCII)

    def status(state, detail, hint="", action="", digest=""):
        return dict(state=state, detail=detail, hint=hint, action=action,
                    digest=digest, version=image if valid else "", source=source)

    if not valid:
        return status("blocked", "镜像名称不适用", MANUAL)
    try:
        result = subprocess.run(_list_image(image), capture_output=True, timeout=4, check=True)
        if result.stdout.strip():
            return status("ready", "本地目标镜像已存在")
        docker_ok = True
    except (OSError, subprocess.SubprocessError):
        docker_ok = False
    if image != TARGET:
        return status("blocked", "自定义镜像须手动准备", MANUAL)
    if expected and not SHA256.fullmatch(expected):
        return status("blocked", "可信摘要配置无效", "请设置 64 位十六进制 SONIC_VS_SHA256。")
    try:
        fingerprint = _fingerprint(_candidate(cache))
    except (RuntimeError, OSError, ValueError):
        return status("blocked", "无法安全读取缓存", "请检查 SONIC_VS_CACHE_DIR、属主、权限和文件类型。")
    if not fingerprint:
        if not source:
            return status("blocked", "下载源配置无效", "请管理员配置安全的 HTTPS SONIC_VS_URL。")
        if not docker_ok:
            return status("unknown", "未发现缓存，Docker 状态未知", DOCKER_HINT, "download")
        return status("missing", "未发现镜像或缓存", "可下载或由管理员放置离线缓存。", "download")
    checked, digest = _last_check
    if checked != fingerprint:
        return status("cached", "发现本地缓存，尚未核验", "可离线计算 SHA-256。", "verify")
    if expected and digest != expected:
        return status("blocked", "缓存与可信摘要不符", "请检查可信摘要和来源，重新准备缓存。",
                      "download" if source else "", digest)
    if not expected:
        return status("unverified", "等待人工核实 SHA-256", CONFIRM if docker_ok else CONFIRM + DOCKER_HINT,
                      "import" if docker_ok else "", digest)
    if not docker_ok:
        return status("unknown", "缓存与可信摘要一致，Docker 不可用", DOCKER_HINT, "", digest)
    return status("cached", "缓存与可信摘要一致", "可导入本地 Docker。", "import", digest)


def _digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _unique_fields(pairs):
    # Docker also accepts case-insensitive JSON field names.
    if len({key.lower() for key, _ in pairs}) != len(pairs):
        raise ValueError
    return dict(pairs)


def _check_archive(path):
    """Accept one Docker-save image only. Never extract paths onto the host."""
    names = set()
    metadata = {}
    try:
        with gzip.open(path, "rb") as stream:
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for member in archive:
                    name = str(Path(member.name))
                    if (name in names or name.startswith("/") or ".." in Path(name).parts
                            or not (member.isreg() or member.isdir())):
                        raise ValueError
                    names.add(name)
                    if name in ("manifest.json", "repositories", "index.json"):
                        if not member.isreg() or member.size > 1024 * 1024:
                            raise ValueError
                        metadata[name] = json.loads(archive.extractfile(member).read(),
                                                    object_pairs_hook=_unique_fields)
            # Force the gzip CRC check even after the tar end marker.
            while stream.read(1024 * 1024):
                pass
        entry, = metadata["manifest.json"]
        aliases = (TARGET, "docker.io/library/" + TARGET)
        if (not isinstance(entry["RepoTags"], list) or len(entry["RepoTags"]) != 1
                or entry["RepoTags"][0] not in aliases or entry["Config"] not in names
                or not isinstance(entry["Layers"], list) or not entry["Layers"]
                or any(layer not in names for layer in entry["Layers"])):
            raise ValueError
        if "repositories" in metadata:
            repo, = metadata["repositories"]
            if repo + ":latest" not in aliases or list(metadata["repositories"][repo]) != ["latest"]:
                raise ValueError
        if "index.json" in metadata:
            descriptor, = metadata["index.json"]["manifests"]
            annotations = descriptor["annotations"]
            if (annotations["io.containerd.image.name"] not in aliases
                    or annotations.get("org.opencontainers.image.ref.name", "latest") != "latest"):
                raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, tarfile.TarError,
            EOFError, gzip.BadGzipFile, zlib.error):
        raise RuntimeError("压缩包损坏或包含非目标镜像；仅支持单一 docker-sonic-vs:latest 标签。") from None


def _command(run, argv, error):
    try:
        return run(argv)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        # Do not relay stderr, the configured URL, or local paths to the UI.
        raise RuntimeError(error) from None


def _download(url, output, run):
    _command(run, ["curl", "-q", "--globoff", "--proto", "=https", "--proto-redir", "=https",
                   "--http1.1", "--location", "--max-redirs", "5", "--fail", "--silent",
                   "--connect-timeout", "20", "--max-time", "1800", "--retry", "5",
                   "--max-filesize", str(4 * 1024 ** 3),
                   "--retry-delay", "5", "--output", str(output), "--url", url],
             "下载未完成，请检查网络及 HTTPS 来源。")


def _import(snapshot, run, progress):
    progress("正在复核本地目标标签")
    if _command(run, _list_image(TARGET), DOCKER_HINT).strip():
        raise RuntimeError("目标镜像已存在，不允许覆盖。")
    progress("正在导入已核验的 VS 镜像")
    _command(run, ["docker", "load", "-i", str(snapshot)], "导入未完成，请检查 Docker 和可用空间。")
    tags = _command(run, ["docker", "image", "inspect", "--format", "{{json .RepoTags}}", TARGET],
                    "无法确认导入结果，请手动检查本地镜像。")
    try:
        labels = json.loads(tags)
        if isinstance(labels, list) and TARGET in labels:
            return
    except (TypeError, ValueError):
        pass
    raise RuntimeError("导入后未找到正确的目标标签，请手动检查本地镜像。")


@contextmanager
def _locked_cache(cache, create):
    import fcntl
    _candidate(cache)
    if create:
        cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = os.open(cache.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield _candidate(cache)
    finally:
        os.close(lock)


def _verify(path, expected, progress, *, original=None):
    global _last_check
    progress("正在计算 VS 缓存 SHA-256")
    before = _fingerprint(original) if original else None
    if original and not before:
        raise RuntimeError("请先准备本地镜像缓存。")
    if original and original != path:
        # Docker must receive the same private copy whose bytes we verified.
        shutil.copyfile(original, path)
    digest = _digest(path)
    if original:
        if _fingerprint(original) != before:
            raise RuntimeError("缓存已变化，请重新核验。")
        _last_check = before, digest
    if expected and digest != expected:
        raise RuntimeError("SHA-256 与可信摘要不符，已停止。")
    return digest


def _summary(digest, expected):
    return "SHA-256: " + digest + "。 " + ("与可信摘要一致。" if expected else CONFIRM)


def _check_gzip(path):
    # Reject truncated / non-gzip responses without parsing untrusted tar metadata.
    size = 0
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > 8 * 1024 ** 3:
                raise RuntimeError("下载的镜像解压后超过 8 GiB，请手动准备。")
    if not size:
        raise RuntimeError("下载的压缩包为空。")


def prepare(action, run, progress, approved_digest=""):
    """One explicit action. A caller can confirm a digest, never a path, URL or tag."""
    global _last_check
    image, url, expected, cache = _settings()
    if image != TARGET:
        raise RuntimeError(MANUAL)
    if action not in ("download", "verify", "import"):
        raise RuntimeError("不支持的镜像准备操作。")
    if expected and not SHA256.fullmatch(expected):
        raise RuntimeError("请先修正 SONIC_VS_SHA256。")
    if not isinstance(approved_digest, str) or (approved_digest and (
            action != "import" or not SHA256.fullmatch(approved_digest))):
        raise RuntimeError("仅导入时可确认完整 SHA-256。")
    if action == "import" and not (expected or approved_digest):
        raise RuntimeError(CONFIRM)
    if action == "download" and not _source(url):
        raise RuntimeError("请管理员配置安全的 HTTPS SONIC_VS_URL。")
    try:
        with _locked_cache(cache, action == "download") as candidate:
            if action == "verify":
                digest = _verify(candidate, expected, progress, original=candidate)
                message = _summary(digest, expected)
                progress(message)
                return message
            with tempfile.TemporaryDirectory(dir=cache.parent, prefix=".vs-") as tmp:
                snapshot = Path(tmp) / cache.name
                if action == "download":
                    progress("正在从管理员配置的 HTTPS 来源下载 VS 镜像")
                    _download(url, snapshot, run)
                    digest = _verify(snapshot, expected, progress)
                    if expected:
                        progress("正在检查镜像归档和目标标签")
                        _check_archive(snapshot)
                    else:
                        _check_gzip(snapshot)
                    message = _summary(digest, expected)
                    progress(message)
                    destination = cache if expected else cache.with_suffix(".gz.pending")
                    snapshot.replace(destination)
                    if expected and candidate != cache:
                        candidate.unlink()
                    _last_check = _fingerprint(destination), digest
                    return message

                digest = _verify(snapshot, expected, progress, original=candidate)
                if approved_digest and digest != approved_digest.lower():
                    raise RuntimeError("SHA-256 与人工确认值不符，请重新核验。")
                progress("正在检查镜像归档和目标标签")
                _check_archive(snapshot)
                _import(snapshot, run, progress)
                if candidate != cache:
                    snapshot.replace(cache)
                    candidate.unlink()
                return "VS 镜像已导入，目标标签核验通过。"
    except BlockingIOError:
        raise RuntimeError("缓存正由其他任务使用，请稍后再试。") from None
    except (gzip.BadGzipFile, EOFError, zlib.error):
        raise RuntimeError("下载的压缩包不完整或格式错误。") from None
    except (OSError, ValueError):
        raise RuntimeError("缓存操作失败，请检查目录、权限及可用空间。") from None


def main():
    if len(sys.argv) != 1:
        sys.exit("不接受参数；请由管理员在 lab.env 配置下载源和可信摘要。")

    def run(argv, *, cwd=None):
        return subprocess.run(argv, cwd=cwd, check=True, capture_output=True, text=True).stdout

    try:
        prepare("download", run, print)
    except RuntimeError as exc:
        sys.exit(str(exc))
    _, _, expected, cache = _settings()
    print("DOWNLOAD_OK:", cache if expected else cache.with_suffix(".gz.pending"))
    if not expected:
        print("待核验文件尚未启用。请核对摘要后在工作台确认导入，或手动核验后加载。")


if __name__ == "__main__":
    main()
