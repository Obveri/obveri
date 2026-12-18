from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from obveri.candidate import CandidateChangedError, candidate_digest


def main() -> int:
    try:
        print(candidate_digest(Path.cwd()))
    except (CandidateChangedError, OSError, UnicodeError) as error:
        print(f"candidate hash blocked: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
