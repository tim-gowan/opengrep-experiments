#!/usr/bin/env python3
"""Autonomous SARIF corpus pipeline orchestrator (clone → scan → extract)."""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = REPO_ROOT / "outputs" / "corpus"
DEFAULT_WORK = REPO_ROOT / "work" / "corpus-repos"


@dataclass
class RepoEntry:
    name: str
    url: str
    ref: str = ""
    category: str = "unknown"
    enabled: bool = True
    scan_paths: list[str] = field(default_factory=list)


@dataclass
class PipelineConfig:
    tools: set[str]
    repo_workers: int
    extract_workers: int
    force: bool
    use_docker: bool
    snyk_image: str
    progress_file: Path | None


class ProgressEmitter:
    """Structured progress events on stdout + optional JSONL file (streamable)."""

    def __init__(self, progress_file: Path | None = None):
        self.progress_file = progress_file
        self._lock = threading.Lock()
        self.summary: dict[str, Any] = {
            "started_at": utc_now(),
            "updated_at": utc_now(),
            "total": 0,
            "completed": 0,
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "current": None,
            "repos": {},
        }
        if progress_file:
            progress_file.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: str, **fields: Any) -> None:
        payload = {"ts": utc_now(), "event": event, **fields}
        line = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
            if self.progress_file:
                with self.progress_file.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                    handle.flush()
            self._update_summary(event, fields)

    def _update_summary(self, event: str, fields: dict[str, Any]) -> None:
        self.summary["updated_at"] = utc_now()
        if event == "pipeline_start":
            self.summary["total"] = fields.get("total", 0)
        elif event == "repo_start":
            self.summary["current"] = fields.get("repo")
            name = fields.get("repo", "")
            self.summary["repos"].setdefault(name, {"status": "running", "stage": "start"})
        elif event == "repo_stage":
            name = fields.get("repo", "")
            self.summary["repos"].setdefault(name, {})
            self.summary["repos"][name]["stage"] = fields.get("stage")
            self.summary["repos"][name]["status"] = "running"
        elif event in ("repo_done", "repo_skip", "repo_fail"):
            name = fields.get("repo", "")
            status = {
                "repo_done": "success",
                "repo_skip": "skipped",
                "repo_fail": "failed",
            }[event]
            self.summary["repos"][name] = {
                "status": status,
                "message": fields.get("message", ""),
                "rows": fields.get("rows"),
                "duration_s": fields.get("duration_s"),
            }
            self.summary["completed"] += 1
            if status == "success":
                self.summary["succeeded"] += 1
            elif status == "skipped":
                self.summary["skipped"] += 1
            else:
                self.summary["failed"] += 1
            self.summary["current"] = None
        self._write_summary()

    def _write_summary(self) -> None:
        if not self.progress_file:
            return
        summary_path = self.progress_file.parent / "progress.summary.json"
        with summary_path.open("w", encoding="utf-8") as handle:
            json.dump(self.summary, handle, indent=2)
            handle.flush()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_cmd(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    log_file: TextIO | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
    )
    if log_file:
        log_file.write(f"$ {' '.join(args)}\n")
        if proc.stdout:
            log_file.write(proc.stdout)
        if proc.stderr:
            log_file.write(proc.stderr)
        log_file.flush()
    return proc


def load_csv_repos(path: Path) -> list[RepoEntry]:
    repos: list[RepoEntry] = []
    seen_names: set[str] = set()
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            name = (row.get("name") or "").strip()
            url = (row.get("url") or "").strip()
            if not name or not url:
                continue
            if name in seen_names:
                name = f"{name}-{len(seen_names)}"
            seen_names.add(name)
            repos.append(
                RepoEntry(
                    name=name,
                    url=url,
                    category=(row.get("category") or "unknown").strip(),
                    enabled=True,
                )
            )
    return repos


def load_json_manifest(path: Path) -> list[RepoEntry]:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    repos: list[RepoEntry] = []
    for item in data.get("repos") or []:
        if item.get("enabled") is False:
            continue
        repos.append(
            RepoEntry(
                name=str(item["name"]),
                url=str(item["url"]),
                ref=str(item.get("ref") or ""),
                category=str(item.get("category") or "unknown"),
                enabled=True,
                scan_paths=list(item.get("scan_paths") or []),
            )
        )
    return repos


def clone_or_update(repo: RepoEntry, work_dir: Path, emitter: ProgressEmitter) -> tuple[bool, str]:
    target = work_dir / repo.name
    if target.exists() and (target / ".git").exists():
        emitter.emit("repo_stage", repo=repo.name, stage="git_fetch")
        fetch = run_cmd(["git", "fetch", "origin", "--depth", "1"], cwd=target)
        if fetch.returncode != 0:
            return False, (fetch.stderr or fetch.stdout).strip() or "git fetch failed"
        ref = repo.ref or detect_default_branch(target)
        emitter.emit("repo_stage", repo=repo.name, stage="git_reset", ref=ref)
        reset = run_cmd(["git", "reset", "--hard", f"origin/{ref}"], cwd=target)
        if reset.returncode != 0:
            reset = run_cmd(["git", "reset", "--hard", "FETCH_HEAD"], cwd=target)
        clean = run_cmd(["git", "clean", "-fd"], cwd=target)
        if reset.returncode != 0:
            return False, (reset.stderr or reset.stdout).strip() or "git reset failed"
        if clean.returncode != 0:
            return False, (clean.stderr or clean.stdout).strip() or "git clean failed"
        return True, f"updated ({ref})"

    emitter.emit("repo_stage", repo=repo.name, stage="git_clone")
    target.parent.mkdir(parents=True, exist_ok=True)
    clone = run_cmd(["git", "clone", "--depth", "1", "--filter=blob:none", repo.url, str(target)])
    if clone.returncode != 0:
        return False, (clone.stderr or clone.stdout).strip() or "git clone failed"
    return True, "cloned"


def detect_default_branch(repo_dir: Path) -> str:
    show = run_cmd(["git", "remote", "show", "origin"], cwd=repo_dir)
    if show.returncode == 0:
        for line in show.stdout.splitlines():
            line = line.strip()
            if line.startswith("HEAD branch:"):
                branch = line.split(":", 1)[1].strip()
                if branch:
                    return branch
    for fallback in ("main", "master", "develop"):
        probe = run_cmd(["git", "rev-parse", "--verify", f"origin/{fallback}"], cwd=repo_dir)
        if probe.returncode == 0:
            return fallback
    return "main"


def scan_target_path(repo_dir: Path, scan_paths: list[str]) -> Path:
    if scan_paths:
        return repo_dir / scan_paths[0]
    return repo_dir


def run_snyk_scan(
    repo: RepoEntry,
    repo_dir: Path,
    out_sarif: Path,
    config: PipelineConfig,
    log_file: TextIO | None,
) -> tuple[bool, str]:
    token = os.environ.get("SNYK_TOKEN", "")
    if not token:
        return False, "SNYK_TOKEN not set"

    target = scan_target_path(repo_dir, repo.scan_paths)
    out_sarif.parent.mkdir(parents=True, exist_ok=True)

    if config.use_docker:
        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "-e",
            f"SNYK_TOKEN={token}",
            "-e",
            f"SCAN_TARGET=/work/repo",
            "-e",
            f"OUT_SARIF=/out/snyk.sarif",
            "-v",
            f"{repo_dir.resolve()}:/work/repo:ro",
            "-v",
            f"{out_sarif.parent.resolve()}:/out",
            config.snyk_image,
        ]
        proc = run_cmd(docker_cmd, log_file=log_file)
    else:
        snyk_bin = shutil.which("snyk") or "snyk"
        proc = run_cmd(
            [
                snyk_bin,
                "code",
                "test",
                "--sarif-file-output=" + str(out_sarif),
                str(target),
            ],
            env={"SNYK_TOKEN": token},
            log_file=log_file,
        )

    if out_sarif.exists() and out_sarif.stat().st_size > 0:
        return True, "sarif written"

    err = (proc.stderr or proc.stdout).strip()
    # Snyk exits non-zero when findings exist; SARIF may still be valid.
    if out_sarif.exists() and out_sarif.stat().st_size > 0:
        return True, "sarif written (non-zero exit)"
    return False, err or f"snyk exit {proc.returncode}"


def run_extract(
    repo: RepoEntry,
    repo_dir: Path,
    sarif_path: Path,
    jsonl_path: Path,
    scan_id: str,
    workers: int,
) -> tuple[bool, str, int]:
    extract_script = REPO_ROOT / "tools" / "sarif-extract.py"
    proc = run_cmd(
        [
            sys.executable,
            str(extract_script),
            "extract",
            "--sarif",
            str(sarif_path),
            "--repo",
            str(repo_dir),
            "--tool",
            "snyk",
            "--output",
            str(jsonl_path),
            "--scan-id",
            scan_id,
            "--repo-name",
            repo.name,
            "--repo-url",
            repo.url,
            "--repo-ref",
            repo.ref or "default",
            "--workers",
            str(workers),
        ]
    )
    rows = 0
    if jsonl_path.exists():
        with jsonl_path.open(encoding="utf-8") as handle:
            rows = sum(1 for _ in handle)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip() or "extract failed", rows
    return True, f"{rows} rows", rows


def process_repo(
    repo: RepoEntry,
    index: int,
    total: int,
    work_dir: Path,
    output_dir: Path,
    config: PipelineConfig,
    emitter: ProgressEmitter,
) -> None:
    started = time.monotonic()
    emitter.emit("repo_start", repo=repo.name, index=index, total=total, url=repo.url)

    repo_out = output_dir / "snyk" / repo.name
    repo_out.mkdir(parents=True, exist_ok=True)
    status_path = repo_out / "scan_status.json"
    sarif_path = repo_out / "snyk.sarif"
    jsonl_path = repo_out / "corpus.jsonl"
    log_path = repo_out / "scan.log"
    scan_id = f"{utc_now()}_{repo.name}"

    status: dict[str, Any] = {
        "repo": repo.name,
        "url": repo.url,
        "scan_id": scan_id,
        "started_at": utc_now(),
        "stages": {},
    }

    if sarif_path.exists() and jsonl_path.exists() and not config.force:
        emitter.emit("repo_skip", repo=repo.name, message="already scanned", index=index, total=total)
        status["status"] = "skipped"
        status["finished_at"] = utc_now()
        status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")
        return

    repo_dir = work_dir / repo.name
    rows = 0

    with log_path.open("a", encoding="utf-8") as log_file:
        ok, msg = clone_or_update(repo, work_dir, emitter)
        status["stages"]["clone"] = {"ok": ok, "message": msg}
        if not ok:
            status["status"] = "failed"
            status["finished_at"] = utc_now()
            status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")
            emitter.emit(
                "repo_fail",
                repo=repo.name,
                stage="clone",
                message=msg,
                index=index,
                total=total,
                duration_s=round(time.monotonic() - started, 2),
            )
            return

        if "snyk" in config.tools:
            emitter.emit("repo_stage", repo=repo.name, stage="snyk_scan")
            ok, msg = run_snyk_scan(repo, repo_dir, sarif_path, config, log_file)
            status["stages"]["snyk"] = {"ok": ok, "message": msg}
            if not ok:
                status["status"] = "failed"
                status["finished_at"] = utc_now()
                status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")
                emitter.emit(
                    "repo_fail",
                    repo=repo.name,
                    stage="snyk",
                    message=msg,
                    index=index,
                    total=total,
                    duration_s=round(time.monotonic() - started, 2),
                )
                return

            emitter.emit("repo_stage", repo=repo.name, stage="sarif_extract")
            ok, msg, rows = run_extract(
                repo, repo_dir, sarif_path, jsonl_path, scan_id, config.extract_workers
            )
            status["stages"]["extract"] = {"ok": ok, "message": msg, "rows": rows}
            if not ok:
                status["status"] = "failed"
                status["finished_at"] = utc_now()
                status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")
                emitter.emit(
                    "repo_fail",
                    repo=repo.name,
                    stage="extract",
                    message=msg,
                    index=index,
                    total=total,
                    duration_s=round(time.monotonic() - started, 2),
                )
                return

    status["status"] = "success"
    status["finished_at"] = utc_now()
    status["rows"] = rows
    status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")

    append_global_corpus(output_dir, jsonl_path, repo.name)

    duration = round(time.monotonic() - started, 2)
    emitter.emit(
        "repo_done",
        repo=repo.name,
        rows=rows,
        index=index,
        total=total,
        duration_s=duration,
    )


def append_global_corpus(output_dir: Path, repo_jsonl: Path, repo_name: str) -> None:
    global_path = output_dir / "corpus.jsonl"
    lock_path = output_dir / ".corpus.lock"
    output_dir.mkdir(parents=True, exist_ok=True)

    if not repo_jsonl.exists():
        return

    # Simple file lock via exclusive create / spin
    for _ in range(100):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            break
        except FileExistsError:
            time.sleep(0.05)
    else:
        raise TimeoutError("could not acquire corpus lock")

    try:
        with global_path.open("a", encoding="utf-8") as out_handle:
            with repo_jsonl.open(encoding="utf-8") as in_handle:
                for line in in_handle:
                    out_handle.write(line)
    finally:
        lock_path.unlink(missing_ok=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SARIF corpus pipeline orchestrator.")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", help="Repo inventory CSV (name,url,...)")
    src.add_argument("--manifest", help="Repo manifest JSON")

    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--work-dir", default=str(DEFAULT_WORK))
    parser.add_argument(
        "--tools",
        default="snyk",
        help="Comma-separated scanners (default: snyk). Opengrep disabled unless listed.",
    )
    parser.add_argument("--repo-workers", type=int, default=1)
    parser.add_argument("--extract-workers", type=int, default=4)
    parser.add_argument("--force", action="store_true", help="Re-scan even if outputs exist.")
    parser.add_argument(
        "--docker",
        action="store_true",
        help="Run Snyk scans inside docker/snyk-scan container.",
    )
    parser.add_argument("--snyk-image", default="snyk-corpus-scan:latest")
    parser.add_argument(
        "--progress-file",
        default=None,
        help="Append structured JSON progress lines here (default: <output>/progress.jsonl).",
    )
    parser.add_argument("--limit", type=int, default=0, help="Process at most N repos (0=all).")
    parser.add_argument("--offset", type=int, default=0, help="Skip first N repos.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    output_dir = Path(args.output).resolve()
    work_dir = Path(args.work_dir).resolve()
    progress_file = Path(args.progress_file) if args.progress_file else output_dir / "progress.jsonl"

    if args.csv:
        repos = load_csv_repos(Path(args.csv).resolve())
    else:
        repos = load_json_manifest(Path(args.manifest).resolve())

    if args.offset:
        repos = repos[args.offset :]
    if args.limit:
        repos = repos[: args.limit]

    tools = {t.strip().lower() for t in args.tools.split(",") if t.strip()}
    config = PipelineConfig(
        tools=tools,
        repo_workers=max(1, args.repo_workers),
        extract_workers=max(1, args.extract_workers),
        force=args.force,
        use_docker=args.docker,
        snyk_image=args.snyk_image,
        progress_file=progress_file,
    )

    emitter = ProgressEmitter(progress_file)
    emitter.emit(
        "pipeline_start",
        total=len(repos),
        tools=sorted(tools),
        output=str(output_dir),
        work_dir=str(work_dir),
        repo_workers=config.repo_workers,
    )

    total = len(repos)
    if config.repo_workers == 1:
        for idx, repo in enumerate(repos, start=1):
            process_repo(repo, idx, total, work_dir, output_dir, config, emitter)
    else:
        with ThreadPoolExecutor(max_workers=config.repo_workers) as pool:
            futures = {
                pool.submit(
                    process_repo, repo, idx, total, work_dir, output_dir, config, emitter
                ): repo
                for idx, repo in enumerate(repos, start=1)
            }
            for future in as_completed(futures):
                future.result()

    emitter.emit("pipeline_done", **emitter.summary)
    return 0 if emitter.summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
