#!/usr/bin/env python3
"""Content-addressed SHA-256 Merkle DAG ledger for echo-dag (stdlib only)."""
from __future__ import annotations

import argparse
import collections
from collections.abc import Iterator
import contextlib
import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any
import unicodedata

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_LANES_PATH = PACKAGE_DIR / "data" / "default-lanes.json"
MAX_EXEMPLAR_BYTES = 2 * 1024 * 1024

LAYER_RANK: dict[str, int] = {
    "L0_EXEMPLAR": 0,
    "L1_QUARANTINE": 1,
    "L2_SYNOPSIS": 2,
    "L3_COMPOSITE": 3,
}

MODALITY_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*(?:\n|$)", re.DOTALL)

NODE_DOMAIN_PREFIX = b"echo:node:v1\x00"
FUSION_DOMAIN_PREFIX = b"echo:fusion:v1\x00"

_WSL_UNC_PREFIXES: tuple[str, ...] = (
    "\\" * 2 + "wsl$" + "\\",
    "\\" * 2 + "wsl.localhost" + "\\",
)
_EXTENDED_UNC_PREFIX = "\\" * 2 + "?\\unc\\"

_LANES_CACHE: dict[Path, tuple[tuple[int, int, int], dict[str, dict[str, Any]]]] = {}


class EchoDagError(ValueError):
    """Fail-closed error for Echo DAG, provenance, or verification violations."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_state_dir() -> Path:
    override = os.environ.get("ECHO_DAG_STATE_DIR")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".local" / "state" / "echo-dag"


def default_lanes_path() -> Path:
    override = os.environ.get("ECHO_DAG_LANES_PATH")
    if override:
        return Path(override).expanduser()
    return DEFAULT_LANES_PATH


def validate_modality(modality: str) -> str:
    if not isinstance(modality, str) or not MODALITY_RE.match(modality):
        raise EchoDagError(
            "INVALID_MODALITY",
            f"Modality '{modality}' must be non-empty kebab-case matching ^[a-z0-9]+(?:-[a-z0-9]+)*$.",
        )
    return modality


def strip_invisible(text: str) -> str:
    return ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", text))


def canonical_text(text: str) -> str:
    """Normalize text deterministically: NFKC, strip zero-width/bidi controls, LF newlines."""
    norm = strip_invisible(text).replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip(" \t") for line in norm.split("\n")]
    joined = "\n".join(lines).strip("\n")
    return f"{joined}\n" if joined.strip() else ""


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON byte representation (RFC 8785-style sorted keys, compact)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_text(text: str) -> str:
    return sha256_hex(canonical_text(text).encode("utf-8"))


def hash_file(path: Path) -> str:
    return sha256_hex(path.read_bytes())


def hash_node(
    layer: str,
    payload: dict[str, Any],
    parents: list[str],
    supersedes_root: str | None = None,
) -> str:
    """Domain-separated SHA-256 content digest for a Merkle DAG node."""
    if layer not in LAYER_RANK:
        raise EchoDagError("INVALID_LAYER", f"Unknown DAG layer: {layer}")
    sorted_parents = sorted(set(parents))
    sup_str = supersedes_root or ""
    blob = (
        NODE_DOMAIN_PREFIX
        + layer.encode("utf-8")
        + b"\x00"
        + canonical_json(payload)
        + b"\x00"
        + ",".join(sorted_parents).encode("utf-8")
        + b"\x00"
        + sup_str.encode("utf-8")
    )
    return sha256_hex(blob)


def hash_composite_root(
    modality: str,
    pass_index: int,
    choreography: dict[str, Any],
    stress_test: dict[str, Any],
    l2_hashes: list[str],
    bundle_file_hashes: dict[str, str],
) -> str:
    """Domain-separated Merkle root committing to modality, pass, choreography, critique, L2 leaves, and bundle files."""
    validate_modality(modality)
    sorted_leaves = sorted(set(l2_hashes))
    blob = (
        FUSION_DOMAIN_PREFIX
        + modality.encode("utf-8")
        + b"\x00"
        + str(int(pass_index)).encode("utf-8")
        + b"\x00"
        + canonical_json(choreography)
        + b"\x00"
        + canonical_json(stress_test)
        + b"\x00"
        + ",".join(sorted_leaves).encode("utf-8")
        + b"\x00"
        + canonical_json(bundle_file_hashes)
    )
    return sha256_hex(blob)


def load_lanes(lanes_path: Path | None = None) -> dict[str, dict[str, Any]]:
    path = lanes_path or default_lanes_path()
    try:
        st = path.stat()
    except OSError as exc:
        raise EchoDagError("MISSING_LANE_REGISTRY", f"Lane registry not found: {path}") from exc
    if not path.is_file():
        raise EchoDagError("MISSING_LANE_REGISTRY", f"Lane registry not found: {path}")
    stat_key = (st.st_mtime_ns, st.st_size, st.st_ino)
    cached = _LANES_CACHE.get(path)
    if cached is not None and cached[0] == stat_key:
        return cached[1]
    data = json.loads(path.read_text(encoding="utf-8"))
    lanes = data.get("lanes")
    if not isinstance(lanes, list) or not lanes:
        raise EchoDagError("INVALID_LANE_REGISTRY", "Lane registry must define a non-empty 'lanes' list.")
    by_id: dict[str, dict[str, Any]] = {}
    for entry in lanes:
        lane_id = entry.get("lane_id")
        if not isinstance(lane_id, str) or not lane_id:
            raise EchoDagError("INVALID_LANE_ENTRY", "Every lane entry requires a non-empty lane_id.")
        if lane_id in by_id:
            raise EchoDagError("DUPLICATE_LANE_ID", f"Duplicate lane_id in registry: {lane_id}")
        by_id[lane_id] = entry
    _LANES_CACHE[path] = (stat_key, by_id)
    return by_id


def parse_top_level_frontmatter(text: str) -> dict[str, str]:
    """Parse top-level YAML frontmatter keys cleanly, supporting > / | multiline scalars and ignoring nested keys."""
    m = FRONTMATTER_RE.match(text.replace("\r\n", "\n"))
    if not m:
        return {}
    out: dict[str, str] = {}
    current_key: str | None = None
    multiline_scalar = False
    for line in m.group(1).splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            if ":" in line:
                key, val = line.split(":", 1)
                key = key.strip()
                val = val.strip()
                if val in {">", ">-", "|", "|-"}:
                    out[key] = ""
                    current_key = key
                    multiline_scalar = True
                elif val == "":
                    # Nested map/list block (e.g. metadata:) — ignore its indented children
                    current_key = None
                    multiline_scalar = False
                else:
                    out[key] = val.strip('"').strip("'")
                    current_key = key
                    multiline_scalar = False
            else:
                current_key = None
                multiline_scalar = False
        elif current_key is not None and multiline_scalar:
            part = line.strip()
            out[current_key] = f"{out[current_key]} {part}".strip()
    return out


def _is_wsl_unc_path(path: Path | str) -> bool:
    raw = str(path).replace("/", "\\").lower()
    if raw.startswith(_EXTENDED_UNC_PREFIX):
        raw = "\\" * 2 + raw[len(_EXTENDED_UNC_PREFIX):]
    return raw.startswith(_WSL_UNC_PREFIXES)


def _is_posix_host() -> bool:
    return os.name == "posix"


def _assert_writable_state_path(path: Path) -> None:
    if _is_posix_host():
        return
    if _is_wsl_unc_path(path):
        raise EchoDagError(
            "WSL_UNC_WRITE_BLOCKED",
            (
                f"Refusing non-POSIX write to WSL UNC path: {path}. "
                "Run Echo DAG writes from a native POSIX environment so 0600/0700 modes "
                "and Linux bundle paths stay canonical."
            ),
        )
    for resolver in (lambda p: os.path.abspath(str(p)), lambda p: p.resolve(strict=False)):
        try:
            resolved = resolver(path)
        except OSError:
            continue
        if _is_wsl_unc_path(resolved):
            raise EchoDagError(
                "WSL_UNC_WRITE_BLOCKED",
                (
                    f"Refusing non-POSIX write to WSL UNC path: {resolved}. "
                    "Run Echo DAG writes from a native POSIX environment so 0600/0700 modes "
                    "and Linux bundle paths stay canonical."
                ),
            )


def _assert_outside_git(path: Path) -> None:
    resolved = path.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            raise EchoDagError(
                "STATE_INSIDE_GIT",
                f"Runtime state path must stay outside Git repositories: {resolved}",
            )


def _chmod_private(path: Path, mode: int) -> None:
    if os.name == "posix":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _normalize_temp_prefix(path: Path) -> Path:
    """Resolve only the OS tempdir prefix (e.g. macOS /var -> /private/var) without resolving target symlinks."""
    raw = Path(os.path.abspath(os.fspath(path)))
    try:
        raw_tmp = Path(os.path.abspath(tempfile.gettempdir()))
        if not raw_tmp.is_symlink() and raw.is_relative_to(raw_tmp):
            return raw_tmp.resolve() / raw.relative_to(raw_tmp)
    except OSError:
        pass
    return raw


def safe_path(path: Path | str) -> Path:
    """Reject symlinks, junctions, and multi-hardlink regular files across existing path components."""
    p = _normalize_temp_prefix(Path(path))
    for part in [*reversed(p.parents), p]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400):
            raise EchoDagError("UNSAFE_PATH", f"Symlinks and junctions are not managed targets: {part}")
        if part == p and stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise EchoDagError("UNSAFE_PATH", f"Hard-linked files are not managed targets: {part}")
    return p


@contextlib.contextmanager
def state_lock(state_dir: Path) -> Iterator[None]:
    """Exclusive advisory file lock over Echo state directory writes."""
    verified_dir = safe_path(state_dir)
    _assert_writable_state_path(verified_dir)
    verified_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private(verified_dir, 0o700)
    lock_path = safe_path(verified_dir / ".echo.lock")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | nofollow, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _append_jsonl_unlocked(path: Path, record: dict[str, Any]) -> None:
    _assert_writable_state_path(path)
    verified = safe_path(path)
    verified.parent.mkdir(parents=True, exist_ok=True)
    _chmod_private(verified.parent, 0o700)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(verified, os.O_WRONLY | os.O_CREAT | os.O_APPEND | nofollow, 0o600)
    line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    _chmod_private(verified, 0o600)


def append_jsonl(path: Path, record: dict[str, Any], *, state_dir: Path | None = None) -> None:
    """Safely append one JSONL line under an exclusive file lock with O_NOFOLLOW and 0o600 mode."""
    with state_lock(state_dir or path.parent):
        _append_jsonl_unlocked(path, record)


def _atomic_write_text(path: Path, content: str, *, private: bool = True) -> None:
    _assert_writable_state_path(path)
    verified = safe_path(path)
    verified.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(verified.parent), prefix=f".{verified.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        if private:
            _chmod_private(tmp_path, 0o600)
        tmp_path.replace(verified)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


@contextlib.contextmanager
def _ledger_file_lock(lock_path: Path) -> Iterator[None]:
    """Serialize concurrent disk writes to a single Echo state directory on POSIX hosts."""
    if fcntl is None:
        yield
        return
    verified = safe_path(lock_path)
    _assert_writable_state_path(verified)
    verified.parent.mkdir(parents=True, exist_ok=True)
    _chmod_private(verified.parent, 0o700)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(verified, os.O_CREAT | os.O_RDWR | nofollow, 0o600)
    _chmod_private(verified, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _validate_parent_layers(
    layer: str,
    parent_nodes: list[dict[str, Any]],
    supersedes_root: str | None,
    payload: dict[str, Any],
) -> None:
    if layer == "L0_EXEMPLAR":
        if parent_nodes:
            raise EchoDagError("LAYER_VIOLATION", "L0_EXEMPLAR nodes must have no parents.")
        return

    if layer == "L1_QUARANTINE":
        if len(parent_nodes) != 1 or parent_nodes[0].get("layer") != "L0_EXEMPLAR":
            raise EchoDagError("LAYER_VIOLATION", "L1_QUARANTINE must have exactly 1 L0_EXEMPLAR parent.")
        return

    if layer == "L2_SYNOPSIS":
        if len(parent_nodes) != 1 or parent_nodes[0].get("layer") != "L1_QUARANTINE":
            raise EchoDagError("LAYER_VIOLATION", "L2_SYNOPSIS must have exactly 1 L1_QUARANTINE parent.")
        return

    if layer == "L3_COMPOSITE":
        l2_parents = [p for p in parent_nodes if p.get("layer") == "L2_SYNOPSIS"]
        l3_parents = [p for p in parent_nodes if p.get("layer") == "L3_COMPOSITE"]
        other_parents = [p for p in parent_nodes if p.get("layer") not in {"L2_SYNOPSIS", "L3_COMPOSITE"}]
        if other_parents:
            raise EchoDagError("LAYER_VIOLATION", "L3_COMPOSITE parents may only be L2_SYNOPSIS or superseded L3_COMPOSITE.")
        if not (4 <= len(l2_parents) <= 5):
            raise EchoDagError("LAYER_VIOLATION", f"L3_COMPOSITE requires 4 or 5 L2_SYNOPSIS parents (got {len(l2_parents)}).")
        if supersedes_root is None:
            if l3_parents:
                raise EchoDagError("LAYER_VIOLATION", "L3_COMPOSITE parent requires supersedes_root to be declared.")
        else:
            if len(l3_parents) != 1 or l3_parents[0].get("hash") != supersedes_root:
                raise EchoDagError("INVALID_SUPERSESSION", "supersedes_root must appear in parents as the single L3 parent.")
            try:
                prev_pass = int(l3_parents[0].get("payload", {}).get("pass_index", 0))
                curr_pass = int(payload.get("pass_index", 0))
            except (TypeError, ValueError) as exc:
                raise EchoDagError("INVALID_PASS_INDEX", "pass_index must be an integer.") from exc
            if curr_pass <= prev_pass:
                raise EchoDagError(
                    "NON_MONOTONIC_PASS",
                    f"Superseding pass_index ({curr_pass}) must exceed prior pass_index ({prev_pass}).",
                )


class EchoLedger:
    """Append-only content-addressed Merkle DAG ledger persisted outside Git."""

    def __init__(self, state_dir: Path | str | None = None):
        self.state_dir = Path(state_dir).expanduser() if state_dir else default_state_dir()
        self.events_path = self.state_dir / "events.jsonl"
        self.dag_path = self.state_dir / "dag.json"
        self._nodes_cache: dict[str, dict[str, Any]] | None = None
        self._nodes_cache_key: tuple[str, int, int, int] | None = None
        self._acyclic_verified_key: tuple[str, int, int, int] | None = None
        self._batch_depth: int = 0
        self._batch_pending_records: dict[str, dict[str, Any]] = {}
        self._pending_in_cache: bool = True

    def _current_source_stat(self) -> tuple[str, int, int, int] | None:
        try:
            st = self.events_path.stat()
            if self.events_path.is_file():
                return ("events", st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            pass
        try:
            st = self.dag_path.stat()
            if self.dag_path.is_file():
                return ("dag", st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            pass
        return None

    def ensure_dirs(self) -> None:
        _assert_writable_state_path(self.state_dir)
        safe_path(self.state_dir)
        _assert_outside_git(self.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        _chmod_private(self.state_dir, 0o700)

    def _invalidate_cache(self) -> None:
        self._nodes_cache = None
        self._nodes_cache_key = None
        self._acyclic_verified_key = None

    def _load_events(self) -> dict[str, dict[str, Any]]:
        safe_path(self.events_path)
        nodes: dict[str, dict[str, Any]] = {}
        for line_no, raw in enumerate(self.events_path.read_text(encoding="utf-8").splitlines(), 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                node = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise EchoDagError("CORRUPT_LEDGER", f"Invalid JSON at events.jsonl:{line_no}") from exc
            node_hash = node.get("hash")
            if not isinstance(node_hash, str) or len(node_hash) != 64:
                raise EchoDagError("CORRUPT_NODE", f"Invalid node hash at events.jsonl:{line_no}")
            nodes[node_hash] = node
        return nodes

    def _load_snapshot(self) -> dict[str, dict[str, Any]]:
        safe_path(self.dag_path)
        try:
            data = json.loads(self.dag_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise EchoDagError("CORRUPT_SNAPSHOT", "Invalid JSON in dag.json") from exc
        nodes = data.get("nodes")
        if not isinstance(nodes, dict):
            raise EchoDagError("CORRUPT_SNAPSHOT", "dag.json missing 'nodes' map.")
        return nodes

    def _load_from_disk(self, stat_key: tuple[str, int, int, int] | None) -> dict[str, dict[str, Any]]:
        if stat_key is None:
            return {}
        if stat_key[0] == "events":
            return self._load_events()
        return self._load_snapshot()

    def _load_nodes_cached(self) -> dict[str, dict[str, Any]]:
        if self._batch_depth > 0 and self._nodes_cache is not None:
            return self._nodes_cache
        stat_key = self._current_source_stat()
        if self._nodes_cache is not None and stat_key == self._nodes_cache_key:
            return self._nodes_cache
        nodes = self._load_from_disk(stat_key)
        self._nodes_cache = nodes
        self._nodes_cache_key = stat_key
        if stat_key is None or self._acyclic_verified_key != stat_key:
            self._acyclic_verified_key = None
        return nodes

    def load_nodes(self) -> dict[str, dict[str, Any]]:
        return copy.deepcopy(self._load_nodes_cached())

    def _append_events(self, lines: list[str]) -> None:
        if not lines:
            return
        _assert_writable_state_path(self.events_path)
        verified = safe_path(self.events_path)
        verified.parent.mkdir(parents=True, exist_ok=True)
        _chmod_private(verified.parent, 0o700)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(verified, os.O_WRONLY | os.O_CREAT | os.O_APPEND | nofollow, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
            fh.flush()
            os.fsync(fh.fileno())
        _chmod_private(verified, 0o600)

    def _write_snapshot(self, nodes: dict[str, dict[str, Any]]) -> None:
        snapshot = {
            "schema_version": 1,
            "updated_at": utc_now(),
            "node_count": len(nodes),
            "nodes": nodes,
        }
        _atomic_write_text(
            self.dag_path,
            json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            private=True,
        )

    def _flush_batch(self) -> None:
        if not self._batch_pending_records:
            return
        pending = list(self._batch_pending_records.values())
        try:
            self.ensure_dirs()
            with _ledger_file_lock(self.state_dir / ".echo_dag.lock"):
                disk_stat = self._current_source_stat()
                if (
                    self._nodes_cache is not None
                    and self._pending_in_cache
                    and disk_stat == self._nodes_cache_key
                ):
                    disk_nodes = self._nodes_cache
                    to_append_recs = pending
                    reconciled = False
                else:
                    reconciled = True
                    disk_nodes = self._load_from_disk(disk_stat)
                    to_append_recs = []
                    for rec in pending:
                        h = rec["hash"]
                        if h in disk_nodes:
                            continue
                        for p_hash in rec.get("parents", []):
                            if p_hash not in disk_nodes:
                                raise EchoDagError("MISSING_PARENT", f"Parent node not found in DAG: {p_hash}")
                        disk_nodes[h] = rec
                        to_append_recs.append(rec)
                    if disk_nodes:
                        self._verify_acyclic_map(disk_nodes)
                if to_append_recs:
                    self._append_events(
                        [json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n" for rec in to_append_recs]
                    )
                if to_append_recs or reconciled:
                    self._write_snapshot(disk_nodes)
                new_key = self._current_source_stat()
                self._nodes_cache = disk_nodes
                self._nodes_cache_key = new_key
                self._acyclic_verified_key = new_key
                self._batch_pending_records.clear()
                self._pending_in_cache = True
        except BaseException:
            self._invalidate_cache()
            self._pending_in_cache = False
            raise

    @contextlib.contextmanager
    def batch(self) -> Iterator[EchoLedger]:
        """Coalesce multiple add_node writes into a single events.jsonl append and dag.json snapshot."""
        _assert_writable_state_path(self.state_dir)
        if self._batch_depth == 0:
            self._load_nodes_cached()
            if self._batch_pending_records:
                self._pending_in_cache = False
        self._batch_depth += 1
        body_failed = False
        try:
            yield self
        except BaseException:
            body_failed = True
            raise
        finally:
            self._batch_depth -= 1
            if self._batch_depth == 0:
                if body_failed:
                    self._batch_pending_records.clear()
                    self._pending_in_cache = True
                    self._invalidate_cache()
                else:
                    self._flush_batch()

    def get_node(self, hash_or_prefix: str) -> dict[str, Any]:
        nodes = self._load_nodes_cached()
        if hash_or_prefix in nodes:
            return copy.deepcopy(nodes[hash_or_prefix])
        if len(hash_or_prefix) < 8:
            raise EchoDagError("AMBIGUOUS_PREFIX", "Hash prefix must be at least 8 hex characters.")
        matches = [n for h, n in nodes.items() if h.startswith(hash_or_prefix)]
        if not matches:
            raise EchoDagError("NODE_NOT_FOUND", f"No DAG node matches hash/prefix: {hash_or_prefix}")
        if len(matches) > 1:
            raise EchoDagError("AMBIGUOUS_PREFIX", f"Multiple DAG nodes match prefix: {hash_or_prefix}")
        return copy.deepcopy(matches[0])

    def list_nodes(self, layer: str | None = None) -> list[dict[str, Any]]:
        nodes = list(self._load_nodes_cached().values())
        if layer is not None:
            if layer not in LAYER_RANK:
                raise EchoDagError("INVALID_LAYER", f"Unknown layer filter: {layer}")
            nodes = [n for n in nodes if n.get("layer") == layer]
        nodes.sort(key=lambda n: (LAYER_RANK.get(n.get("layer", ""), 99), n.get("hash", "")))
        return [copy.deepcopy(n) for n in nodes]

    def add_node(
        self,
        layer: str,
        payload: dict[str, Any],
        parents: list[str] | None = None,
        *,
        supersedes_root: str | None = None,
    ) -> dict[str, Any]:
        if layer not in LAYER_RANK:
            raise EchoDagError("INVALID_LAYER", f"Unknown layer: {layer}")
        nodes = self._load_nodes_cached()
        all_parents = sorted(set(parents or []))

        if supersedes_root is not None:
            if layer != "L3_COMPOSITE":
                raise EchoDagError("INVALID_SUPERSESSION", "Only L3_COMPOSITE nodes may supersede a prior root.")
            if supersedes_root not in all_parents:
                all_parents = sorted(set(all_parents + [supersedes_root]))

        parent_nodes: list[dict[str, Any]] = []
        for p_hash in all_parents:
            if p_hash not in nodes:
                raise EchoDagError("MISSING_PARENT", f"Parent node not found in DAG: {p_hash}")
            parent_nodes.append(nodes[p_hash])

        _validate_parent_layers(layer, parent_nodes, supersedes_root, payload)

        node_hash = hash_node(layer, payload, all_parents, supersedes_root)
        if node_hash in nodes:
            return copy.deepcopy(nodes[node_hash])

        record: dict[str, Any] = {
            "schema_version": 1,
            "hash": node_hash,
            "layer": layer,
            "parents": list(all_parents),
            "supersedes_root": supersedes_root,
            "payload": copy.deepcopy(payload),
            "recorded_at": utc_now(),
        }

        # Verify pre-existing DAG acyclicity once per loaded state. Adding a brand-new
        # sink node (not yet in nodes, all parents already in nodes) cannot form a cycle.
        already_verified = (
            self._nodes_cache_key is not None
            and self._acyclic_verified_key == self._nodes_cache_key
        ) or (not nodes)
        if not already_verified:
            candidate_nodes = dict(nodes)
            candidate_nodes[node_hash] = record
            self._verify_acyclic_map(candidate_nodes)
            self._acyclic_verified_key = self._nodes_cache_key

        if self._batch_depth > 0:
            nodes[node_hash] = record
            self._batch_pending_records[node_hash] = record
            return copy.deepcopy(record)

        try:
            self.ensure_dirs()
            with _ledger_file_lock(self.state_dir / ".echo_dag.lock"):
                disk_stat = self._current_source_stat()
                if disk_stat != self._nodes_cache_key:
                    nodes = self._load_from_disk(disk_stat)
                    if node_hash in nodes:
                        self._nodes_cache = nodes
                        self._nodes_cache_key = disk_stat
                        return copy.deepcopy(nodes[node_hash])
                    for p_hash in all_parents:
                        if p_hash not in nodes:
                            raise EchoDagError("MISSING_PARENT", f"Parent node not found in DAG: {p_hash}")
                    candidate_nodes = dict(nodes)
                    candidate_nodes[node_hash] = record
                    self._verify_acyclic_map(candidate_nodes)
                nodes[node_hash] = record
                self._append_events([json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"])
                self._write_snapshot(nodes)
                new_key = self._current_source_stat()
                self._nodes_cache = nodes
                self._nodes_cache_key = new_key
                self._acyclic_verified_key = new_key
        except BaseException:
            self._invalidate_cache()
            raise

        return copy.deepcopy(record)

    @staticmethod
    def _verify_acyclic_map(nodes: dict[str, dict[str, Any]]) -> list[str]:
        in_degree: dict[str, int] = {h: 0 for h in nodes}
        children: dict[str, list[str]] = collections.defaultdict(list)

        for h, node in nodes.items():
            layer = node.get("layer")
            if layer not in LAYER_RANK:
                raise EchoDagError("INVALID_LAYER", f"Node {h} has unknown layer: {layer}")
            sup = node.get("supersedes_root")
            p_hashes = node.get("parents", [])
            parent_nodes: list[dict[str, Any]] = []
            for p_hash in p_hashes:
                if p_hash not in nodes:
                    raise EchoDagError("MISSING_PARENT", f"Node {h} references missing parent {p_hash}")
                p_node = nodes[p_hash]
                if p_node.get("layer") not in LAYER_RANK:
                    raise EchoDagError("INVALID_LAYER", f"Parent {p_hash} has unknown layer.")
                parent_nodes.append(p_node)
                children[p_hash].append(h)
                in_degree[h] += 1
            _validate_parent_layers(layer, parent_nodes, sup, node.get("payload", {}))

        queue = collections.deque(sorted(h for h, deg in in_degree.items() if deg == 0))
        order: list[str] = []
        while queue:
            curr = queue.popleft()
            order.append(curr)
            for nxt in sorted(children.get(curr, [])):
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    queue.append(nxt)

        if len(order) != len(nodes):
            raise EchoDagError("CYCLE_DETECTED", "Kahn topological sort failed: cycle detected in Echo DAG.")
        return order

    def verify_acyclic(self) -> list[str]:
        return self._verify_acyclic_map(self._load_nodes_cached())

    def verify_integrity(self) -> dict[str, Any]:
        if self.events_path.is_file() and self.dag_path.is_file():
            events_nodes = self._load_events()
            snap_nodes = self._load_snapshot()
            if canonical_json(events_nodes) != canonical_json(snap_nodes):
                raise EchoDagError(
                    "DAG_SNAPSHOT_DRIFT",
                    "dag.json snapshot does not match events.jsonl append-only log.",
                )
            nodes = events_nodes
        else:
            nodes = self.load_nodes()

        topo_order = self._verify_acyclic_map(nodes)
        counts: dict[str, int] = {k: 0 for k in LAYER_RANK}
        for h in topo_order:
            node = nodes[h]
            expected = hash_node(
                node["layer"],
                node["payload"],
                node.get("parents", []),
                node.get("supersedes_root"),
            )
            if expected != h or node.get("hash") != h:
                raise EchoDagError(
                    "HASH_MISMATCH",
                    f"Integrity check failed for node {h}: recomputed digest {expected}",
                )
            counts[node["layer"]] += 1
        return {
            "status": "PASS",
            "state_dir": str(self.state_dir),
            "node_count": len(nodes),
            "layers": counts,
            "acyclic": True,
        }


def _read_bounded_regular_file(path: Path) -> str:
    verified = safe_path(path)
    try:
        info = verified.lstat()
    except FileNotFoundError as exc:
        raise EchoDagError("MISSING_FILE", f"Input file not found: {path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise EchoDagError("UNSAFE_PATH", f"Non-regular or symlinked input file prohibited: {path}")
    if info.st_size > MAX_EXEMPLAR_BYTES:
        raise EchoDagError("FILE_TOO_LARGE", f"Input file exceeds {MAX_EXEMPLAR_BYTES} byte limit.")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(verified, os.O_RDONLY | nofollow)
    with os.fdopen(fd, "rb") as fh:
        raw_bytes = fh.read(MAX_EXEMPLAR_BYTES + 1)
    if len(raw_bytes) > MAX_EXEMPLAR_BYTES:
        raise EchoDagError("FILE_TOO_LARGE", f"Input file exceeds {MAX_EXEMPLAR_BYTES} byte limit.")
    return raw_bytes.decode("utf-8", errors="replace")


def ingest_exemplar(
    ledger: EchoLedger,
    *,
    lane_id: str,
    uri: str,
    modality: str,
    content: str | None = None,
    content_file: Path | None = None,
    title: str | None = None,
    revision_pin: str | None = None,
    license_name: str | None = None,
    invariants: list[str] | None = None,
    retrieved_at: str | None = None,
    lanes_path: Path | None = None,
) -> dict[str, Any]:
    """Ingest a canonicalized L0_EXEMPLAR node from raw text or a bounded regular file."""
    validate_modality(modality)
    lanes = load_lanes(lanes_path)
    if lane_id not in lanes:
        raise EchoDagError("UNKNOWN_LANE", f"Lane '{lane_id}' is not registered in the active lane registry.")
    if (content is None) == (content_file is None):
        raise EchoDagError("INVALID_INPUT", "Provide exactly one of 'content' or 'content_file'.")

    if content_file is not None:
        raw = _read_bounded_regular_file(content_file)
        resolved_title = title or content_file.stem
    else:
        raw = content or ""
        resolved_title = title or uri.strip()

    norm = canonical_text(raw)
    payload: dict[str, Any] = {
        "lane_id": lane_id,
        "modality": modality,
        "uri": uri.strip(),
        "title": resolved_title,
        "revision_pin": revision_pin or "",
        "license": license_name or "",
        "content": norm,
        "content_sha256": sha256_hex(norm.encode("utf-8")),
        "retrieved_at": retrieved_at or utc_now(),
        "invariants": list(invariants or []),
    }
    return ledger.add_node("L0_EXEMPLAR", payload)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest, verify, or inspect the Echo Merkle DAG ledger.")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override Echo DAG state directory.")
    parser.add_argument("--lanes-path", type=Path, default=None, help="Override discovery lane registry JSON path.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("verify", help="Verify SHA-256 content hashes, snapshot parity, and DAG acyclicity.")
    sub.add_parser("stats", help="Print DAG node counts by layer.")

    p_ing = sub.add_parser("ingest", help="Record an L0_EXEMPLAR node from a file into the DAG.")
    p_ing.add_argument("--lane", required=True, help="Registered discovery lane ID.")
    p_ing.add_argument("--uri", required=True, help="Canonical source URI.")
    p_ing.add_argument("--file", type=Path, required=True, help="Path to UTF-8 exemplar file.")
    p_ing.add_argument("--modality", required=True, help="Kebab-case modality identifier.")
    p_ing.add_argument("--title", default=None, help="Optional human-readable title.")
    p_ing.add_argument("--revision", default=None, help="Immutable source revision pin (e.g. git SHA).")
    p_ing.add_argument("--license", dest="license_name", default=None, help="SPDX or source license string.")
    p_ing.add_argument("--invariants-json", type=Path, default=None, help="Optional JSON array of atomic invariants.")

    args = parser.parse_args(argv)
    ledger = EchoLedger(args.state_dir)
    try:
        if args.cmd == "stats":
            nodes = ledger.list_nodes()
            counts = {k: sum(1 for n in nodes if n["layer"] == k) for k in LAYER_RANK}
            print(json.dumps({"state_dir": str(ledger.state_dir), "node_count": len(nodes), "layers": counts}, indent=2))
            return 0
        if args.cmd == "ingest":
            inv_list: list[str] = []
            if args.invariants_json:
                inv_list = json.loads(args.invariants_json.read_text(encoding="utf-8"))
            node = ingest_exemplar(
                ledger,
                lane_id=args.lane,
                uri=args.uri,
                content_file=args.file,
                modality=args.modality,
                title=args.title,
                revision_pin=args.revision,
                license_name=args.license_name,
                invariants=inv_list,
                lanes_path=args.lanes_path,
            )
            print(json.dumps(node, indent=2))
            return 0
        result = ledger.verify_integrity()
        print(json.dumps(result, indent=2))
        return 0
    except (EchoDagError, OSError, json.JSONDecodeError) as exc:
        code = getattr(exc, "code", "DAG_ERROR")
        print(json.dumps({"status": "FAIL", "error_code": code, "message": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
