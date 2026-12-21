"""check: scan + read lockfile + diff. Reads only; never writes grantlock.json."""

from __future__ import annotations

import os
from typing import Any

from . import lockfile, policy as policy_mod
from .diff import diff
from .inventory import scan


class MissingLockfile(FileNotFoundError):
    pass


def _tree_paths(repo: str, lock_path: str | os.PathLike[str] | None,
                policy_path: str | os.PathLike[str] | None) -> tuple[str, str]:
    """The lock and policy paths. The default ones (in the tree) must not be symbolic links (A-9: a link can point
    outside the tree) and the lock must be a regular file when anything exists under its name (A-3: a directory or
    a dangling link is not a missing lock). Paths given on the command line are used as given."""
    lp = os.fspath(lock_path) if lock_path is not None else os.path.join(repo, lockfile.LOCK_FILENAME)
    pp = os.fspath(policy_path) if policy_path is not None else os.path.join(repo, policy_mod.POLICY_FILENAME)
    if lock_path is None:
        if os.path.islink(lp):
            raise lockfile.LockfileError(f"{lockfile.LOCK_FILENAME} is a symbolic link; commit the lockfile itself")
        if os.path.lexists(lp) and not os.path.isfile(lp):
            raise lockfile.LockfileError(f"{lockfile.LOCK_FILENAME} is not a regular file")
    if policy_path is None and os.path.islink(pp):
        raise policy_mod.PolicyError(f"{policy_mod.POLICY_FILENAME} is a symbolic link; commit the policy itself")
    if not os.path.isfile(lp):
        raise MissingLockfile(f"no lockfile at {os.path.basename(lp)}; run `grantlock lock` and commit it")
    return lp, pp


def check(repo_path: str | os.PathLike[str], lock_path: str | os.PathLike[str] | None = None,
          policy_path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    repo = os.fspath(repo_path)
    lp, pp = _tree_paths(repo, lock_path, policy_path)
    pol = policy_mod.load_policy(pp)
    return diff(scan(repo), lockfile.read(lp), pol)


def evidence(repo_path: str | os.PathLike[str], lock_path: str | os.PathLike[str] | None = None,
             policy_path: str | os.PathLike[str] | None = None,
             previous_lock_path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Build the evidence pack. Reads only; never writes grantlock.json."""
    from .evidence import build_evidence

    repo = os.fspath(repo_path)
    lp, pp = _tree_paths(repo, lock_path, policy_path)
    pol = policy_mod.load_policy(pp)
    inv = scan(repo)
    lock = lockfile.read(lp)
    previous = (lockfile.read(previous_lock_path, "previous lock (--previous-lock)")
                if previous_lock_path is not None else None)
    return build_evidence(inv, lock, diff(inv, lock, pol), pol, previous)
